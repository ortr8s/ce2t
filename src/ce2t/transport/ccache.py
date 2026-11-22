from __future__ import annotations

import base64
import binascii
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from impacket.krb5 import constants
from impacket.krb5.asn1 import AP_REP, AP_REQ, TGS_REP, Authenticator, EncAPRepPart, seq_set
from impacket.krb5.ccache import CCache
from impacket.krb5.gssapi import GSS_C_MUTUAL_FLAG, GSS_C_REPLAY_FLAG, CheckSumField
from impacket.krb5.kerberosv5 import getKerberosTGS
from impacket.krb5.types import KerberosTime, Principal, Ticket
from impacket.spnego import GSSAPI, SPNEGO_NegTokenInit, SPNEGO_NegTokenResp, TypesMech
from pyasn1.codec.der import decoder, encoder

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


def ldap_bind_token(
    secret: str, hostname: str, kdc_host: str, binding: bytes,
) -> tuple[bytes, Callable[[bytes], None]]:
    """Build a Kerberos-only SPNEGO token and its mutual-authentication verifier.

    Both FILE v3/v4 and inline caches use Impacket, with no native GSSAPI or cache writes.
    """
    cache = (decode_base64(secret.removeprefix("base64:")) if secret.startswith("base64:")
             else _parse(Path(secret).read_bytes()))
    _, realm = _read_principal(cache)
    service = f"ldap/{hostname}@{realm}"
    now = datetime.now(UTC)
    credential = cache.getCredential(service, anySPN=False)
    if credential is not None and credential["time"]["endtime"] > now.timestamp():
        tgs = credential.toTGS(service)
        encoded, cipher, key = tgs["KDC_REP"], tgs["cipher"], tgs["sessionKey"]
    else:
        tgt_credential = cache.getCredential(f"krbtgt/{realm}@{realm}", anySPN=False)
        if tgt_credential is None:
            if credential is not None:
                raise TransportError("Kerberos ticket has expired; obtain a fresh ccache")
            raise TransportError("The supplied ccache has no TGT or ticket for the LDAP service")
        if tgt_credential["time"]["endtime"] <= now.timestamp():
            raise TransportError("Kerberos ticket has expired; obtain a fresh ccache")
        tgt = tgt_credential.toTGT()
        encoded, cipher, _, key = getKerberosTGS(
            Principal(service, type=constants.PrincipalNameType.NT_SRV_INST.value),
            realm, kdc_host, tgt["KDC_REP"], tgt["cipher"], tgt["sessionKey"],
        )

    reply = decoder.decode(encoded, asn1Spec=TGS_REP())[0]
    ticket = Ticket()
    ticket.from_asn1(reply["ticket"])
    owner = Principal()
    owner.from_asn1(reply, "crealm", "cname")
    authenticator = Authenticator()
    authenticator["authenticator-vno"] = 5
    authenticator["crealm"] = str(reply["crealm"])
    seq_set(authenticator, "cname", owner.components_to_asn1)
    now = datetime.now(UTC)
    authenticator["ctime"] = KerberosTime.to_asn1(now)
    authenticator["cusec"] = now.microsecond
    checksum = CheckSumField()
    checksum["Bnd"] = binding
    checksum["Flags"] = GSS_C_MUTUAL_FLAG | GSS_C_REPLAY_FLAG
    authenticator["cksum"]["cksumtype"] = 0x8003
    authenticator["cksum"]["checksum"] = checksum.getData()
    request = AP_REQ()
    request["pvno"], request["msg-type"] = 5, constants.ApplicationTagNumbers.AP_REQ.value
    request["ap-options"] = constants.encodeFlags([constants.APOptions.mutual_required.value])
    seq_set(request, "ticket", ticket.to_asn1)
    request["authenticator"]["etype"] = cipher.enctype
    request["authenticator"]["cipher"] = cipher.encrypt(
        key, 11, encoder.encode(authenticator), None,
    )
    mechanism = TypesMech["MS KRB5 - Microsoft Kerberos 5"]
    token = SPNEGO_NegTokenInit()
    token["MechTypes"] = [mechanism]
    envelope = GSSAPI()
    envelope["UUID"] = TypesMech["KRB5 - Kerberos 5"]
    envelope["Payload"] = b"\x01\x00" + encoder.encode(request)
    token["MechToken"] = envelope.getData()

    def verify(response: bytes) -> None:
        # Do not accept LDAP success until the server proves possession of the ticket key.
        try:
            negotiation = SPNEGO_NegTokenResp(response)
            if negotiation.fields.get("NegState", b"\x00") != b"\x00":
                raise ValueError("Incomplete SPNEGO exchange")
            if negotiation.fields.get("SupportedMech", mechanism) not in (
                mechanism, TypesMech["KRB5 - Kerberos 5"],
            ):
                raise ValueError("Unexpected SPNEGO mechanism")
            response_token = negotiation["ResponseToken"]
            if response_token.startswith(b"\x60"):
                wrapped = GSSAPI(response_token)
                if wrapped["OID"] not in (mechanism, TypesMech["KRB5 - Kerberos 5"]):
                    raise ValueError("Unexpected GSS mechanism")
                response_token = wrapped["Payload"]
                if not response_token.startswith(b"\x02\x00"):
                    raise ValueError("Expected AP-REP")
                response_token = response_token[2:]
            reply, trailing = decoder.decode(response_token, asn1Spec=AP_REP())
            if trailing or int(reply["enc-part"]["etype"]) != cipher.enctype:
                raise ValueError("Invalid AP-REP")
            clear = cipher.decrypt(key, 12, reply["enc-part"]["cipher"].asOctets())
            proof = decoder.decode(clear, asn1Spec=EncAPRepPart())[0]
            if (str(proof["ctime"]) != KerberosTime.to_asn1(now)
                    or int(proof["cusec"]) != now.microsecond):
                raise ValueError("AP-REP timestamp mismatch")
        except Exception as exc:
            raise TransportError("Kerberos server mutual authentication failed") from exc

    return token.getData(), verify
