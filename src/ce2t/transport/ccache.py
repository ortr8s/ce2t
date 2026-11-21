from __future__ import annotations

import base64
import binascii
import ctypes
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

from impacket.krb5.ccache import CCache, Credential, KeyBlockV4

from ce2t.exceptions import ConfigurationError, TransportError

# Impacket parsing can surface any of these for a truncated or foreign cache.
_PARSE_ERRORS = (OSError, ValueError, IndexError, KeyError, struct.error, NotImplementedError)


@dataclass(slots=True)
class ResolvedCCache:
    """A validated file path or inline cache, and the identity it holds."""

    secret: str = field(repr=False)
    username: str
    domain: str


def from_path(path: Path) -> ResolvedCCache:
    """Validate an existing ccache file and read the principal it was issued to."""
    expanded = path.expanduser().resolve()
    if not expanded.is_file():
        raise ConfigurationError(f"The credential cache {path} does not exist or is not a file")
    try:
        data = expanded.read_bytes()
    except OSError as exc:
        raise ConfigurationError("The credential cache could not be read") from exc
    username, domain = _read_principal(_parse(data))
    return ResolvedCCache(secret=str(expanded), username=username, domain=domain)


def from_base64(text: str) -> ResolvedCCache:
    """Validate a base64 ccache entirely in memory; keep it inline for the transports."""
    text = "".join(text.split())
    cache = decode_base64(text)
    username, domain = _read_principal(cache)
    return ResolvedCCache(secret=f"base64:{text}", username=username, domain=domain)


def decode_base64(text: str) -> CCache:
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigurationError(
            "The credential cache is not a path, a loot number, or valid base64"
        ) from exc
    if not data:
        raise ConfigurationError("The decoded credential cache is empty")
    return _parse(data)


def _parse(data: bytes) -> CCache:
    try:
        if data[:2] not in (b"\x05\x03", b"\x05\x04"):
            raise ValueError("Unsupported ccache version")
        return CCache(data)
    except _PARSE_ERRORS as exc:
        raise ConfigurationError("The credential cache could not be parsed") from exc


def _read_principal(ccache: CCache) -> tuple[str, str]:
    """Return (username, realm) from the cache's client principal."""
    principal = getattr(ccache, "principal", None)
    if ccache is None or principal is None:
        raise ConfigurationError("The credential cache holds no client principal")
    try:
        domain = principal.realm["data"].decode("utf-8")
        components = principal.components
        username = "/".join(component["data"].decode("utf-8") for component in components)
    except _PARSE_ERRORS as exc:
        raise ConfigurationError("The credential cache principal could not be read") from exc
    if not domain:
        raise ConfigurationError("The credential cache has no realm")
    if not username:
        raise ConfigurationError("The credential cache has no client name")
    return username, domain


class _Krb5Data(ctypes.Structure):
    _fields_ = [("magic", ctypes.c_int32), ("length", ctypes.c_uint), ("data", ctypes.c_char_p)]


def _krb5() -> Any:
    # Use the very same MIT library as GSSAPI (also inside the frozen binary).
    try:
        from gssapi.raw import ext_krb5
    except ImportError as exc:
        raise TransportError(
            "In-memory LDAP ccache requires python-gssapi with MIT Kerberos"
        ) from exc

    library = ctypes.CDLL(ext_krb5.__file__)
    pointer, string = ctypes.c_void_p, ctypes.c_char_p
    signatures = {
        "init_context": [ctypes.POINTER(pointer)],
        "cc_resolve": [pointer, string, ctypes.POINTER(pointer)],
        "parse_name": [pointer, string, ctypes.POINTER(pointer)],
        "cc_initialize": [pointer, pointer, pointer],
        "unmarshal_credentials": [pointer, ctypes.POINTER(_Krb5Data), ctypes.POINTER(pointer)],
        "cc_store_cred": [pointer, pointer, pointer],
        "cc_destroy": [pointer, pointer],
        "free_principal": [pointer, pointer],
        "free_creds": [pointer, pointer],
        "free_context": [pointer],
    }
    try:
        for name, arguments in signatures.items():
            function = getattr(library, f"krb5_{name}")
            function.argtypes = arguments
            function.restype = None if name.startswith("free_") else ctypes.c_int32
    except AttributeError as exc:
        raise TransportError("In-memory LDAP ccache requires MIT Kerberos 1.20 or newer") from exc
    return library


def _check_krb5(code: int) -> None:
    if code:
        raise TransportError(
            f"Cannot import in-memory Kerberos cache (status 0x{code & 0xFFFFFFFF:08x})"
        )


def _escape_principal(value: bytes) -> bytes:
    for old, new in ((b"\\", b"\\\\"), (b"/", b"\\/"), (b"@", b"\\@"),
                     (b"\0", b"\\0"), (b"\n", b"\\n"), (b"\t", b"\\t"), (b"\b", b"\\b")):
        value = value.replace(old, new)
    return value


@contextmanager
def gssapi_cache(secret: str) -> Iterator[str]:
    """Expose an inline cache as MIT MEMORY for the bind, then destroy it; never write a file."""
    if not secret.startswith("base64:"):
        yield secret
        return
    cache = decode_base64(secret.removeprefix("base64:"))
    library = _krb5()
    context, handle, principal = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    name = f"MEMORY:ce2t-{uuid4().hex}"
    try:
        _check_krb5(library.krb5_init_context(ctypes.byref(context)))
        _check_krb5(library.krb5_cc_resolve(context, name.encode(), ctypes.byref(handle)))
        owner = b"/".join(_escape_principal(c["data"]) for c in cache.principal.components)
        owner += b"@" + _escape_principal(cache.principal.realm["data"])
        _check_krb5(library.krb5_parse_name(context, owner, ctypes.byref(principal)))
        _check_krb5(library.krb5_cc_initialize(context, handle, principal))
        for credential in cache.credentials:
            # The native unmarshaller expects FILE v4, including for an input v3 cache.
            header = Credential.CredentialHeaderV4()
            for key in ("client", "server", "time", "is_skey", "tktflags", "num_address"):
                header[key] = credential[key]
            header["key"] = KeyBlockV4()
            for key in ("keytype", "keylen", "keyvalue"):
                header["key"][key] = credential["key"][key]
            data = header.getData() + credential.getData()[len(credential.header):]
            buffer = _Krb5Data(0, len(data), data)
            native = ctypes.c_void_p()
            try:
                _check_krb5(library.krb5_unmarshal_credentials(
                    context, ctypes.byref(buffer), ctypes.byref(native),
                ))
                _check_krb5(library.krb5_cc_store_cred(context, handle, native))
            finally:
                if native:
                    library.krb5_free_creds(context, native)
        yield name
    finally:
        if principal:
            library.krb5_free_principal(context, principal)
        if handle:
            library.krb5_cc_destroy(context, handle)
        if context:
            library.krb5_free_context(context)
