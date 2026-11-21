from __future__ import annotations

import base64
import binascii
import os
import struct
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from impacket.krb5.ccache import CCache

from ce2t.exceptions import ConfigurationError

# Impacket parsing can surface any of these for a truncated or foreign cache.
_PARSE_ERRORS = (OSError, ValueError, IndexError, KeyError, struct.error, NotImplementedError)


@dataclass(slots=True)
class ResolvedCCache:
    """A validated ccache on disk, the identity it holds, and whether we created the file."""

    path: Path
    username: str
    domain: str
    temporary: bool

    def cleanup(self) -> None:
        """Delete the file only if this resolver wrote it; a user's own cache is left alone."""
        if self.temporary:
            with suppress(OSError):
                self.path.unlink(missing_ok=True)


def from_path(path: Path) -> ResolvedCCache:
    """Validate an existing ccache file and read the principal it was issued to."""
    expanded = path.expanduser().resolve()
    if not expanded.is_file():
        raise ConfigurationError(f"The credential cache {path} does not exist or is not a file")
    username, domain = _read_principal(expanded)
    return ResolvedCCache(path=expanded, username=username, domain=domain, temporary=False)


def from_base64(text: str) -> ResolvedCCache:
    """Decode a base64 ccache into a private temporary file and read its principal."""
    try:
        data = base64.b64decode("".join(text.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigurationError(
            "The credential cache is not a path, a loot number, or valid base64"
        ) from exc
    if not data:
        raise ConfigurationError("The decoded credential cache is empty")
    # mkstemp creates the file 0600, so the ticket is never world-readable in transit.
    handle, name = tempfile.mkstemp(suffix=".ccache", prefix="ce2t-")
    path = Path(name)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        username, domain = _read_principal(path)
    except BaseException:
        with suppress(OSError):
            path.unlink(missing_ok=True)
        raise
    return ResolvedCCache(path=path, username=username, domain=domain, temporary=True)


def _read_principal(path: Path) -> tuple[str, str]:
    """Return (username, realm) from the cache's client principal; raise if it cannot be read."""
    try:
        ccache = CCache.loadFile(str(path))
    except _PARSE_ERRORS as exc:
        raise ConfigurationError("The credential cache could not be parsed") from exc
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
