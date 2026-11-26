"""PKCS#10 request building and PKCS#12 packaging; no network or directory access."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.error import PyAsn1Error
from pyasn1_modules import rfc5280

from ce2t.models.constants import (
    APPLICATION_POLICY_EXTENSION_OID,
    DEFAULT_RSA_KEY_SIZE,
    NT_PRINCIPAL_NAME_OID,
    NTDS_OBJECTSID_OID,
    SID_SAN_URI_PREFIX,
    SZOID_NTDS_CA_SECURITY_EXT,
)

UPN_OID = x509.ObjectIdentifier(NT_PRINCIPAL_NAME_OID)
SECURITY_EXTENSION_OID = x509.ObjectIdentifier(SZOID_NTDS_CA_SECURITY_EXT)

# A SID: revision 1, a 48-bit identifier authority, then 1..15 32-bit sub-authorities.
_SID = re.compile(r"S-1-(\d{1,15})((?:-\d{1,10}){1,15})$", re.IGNORECASE | re.ASCII)
_MAX_AUTHORITY = (1 << 48) - 1
_MAX_SUBAUTHORITY = (1 << 32) - 1


class InvalidSidError(ValueError):
    """The supplied string is not a well-formed security identifier."""


def validate_sid(value: str) -> str:
    """Return a stripped SID or raise InvalidSidError for invalid format or ranges.

    Does not verify that the account exists.
    """
    sid = value.strip()
    match = _SID.fullmatch(sid)
    if match is None:
        raise InvalidSidError(
            f"{value!r} is not a SID of the form S-1-<authority>-<sub-authority>...; "
            "expected revision 1 with 1 to 15 numeric sub-authorities"
        )
    if int(match.group(1)) > _MAX_AUTHORITY:
        raise InvalidSidError(f"{value!r} has an identifier authority wider than 48 bits")
    sub_authorities = [int(part) for part in match.group(2).split("-") if part]
    if any(part > _MAX_SUBAUTHORITY for part in sub_authorities):
        raise InvalidSidError(f"{value!r} has a sub-authority wider than 32 bits")
    return sid


def sid_san_uri(sid: str) -> str:
    """Return the bare SID mapping URI, without 'url=' or ASN.1 wrapping (MS-PKCA 3.1.5.2.1.6)."""
    return f"{SID_SAN_URI_PREFIX}{validate_sid(sid)}"


@dataclass(frozen=True, slots=True)
class CertificateMapping:
    """The identity material a domain controller would read from an issued certificate."""

    subject: str
    not_after: datetime
    upn: str
    # SID carried in a SAN uniformResourceIdentifier, or "" when none is present.
    san_uri_sid: str
    # SID carried in szOID_NTDS_CA_SECURITY_EXT, or "" when the extension is absent.
    security_extension_sid: str
    # True when the extension is present but no SID could be read from it, which is not
    # the same as the extension being absent.
    security_extension_unreadable: bool = False
    # The subject's common name on its own, for naming files after the holder.
    common_name: str = ""

    @property
    def identity_label(self) -> str:
        """Name the holder for an operator message. A built-from-AD subject can be empty."""
        if self.subject and self.upn:
            return f"{self.subject} (UPN {self.upn})"
        if self.subject:
            return self.subject
        if self.upn:
            return f"UPN {self.upn}"
        return "no named identity (empty subject, no UPN)"


def build_request(
    common_name: str,
    upn: str = "",
    application_policies: tuple[str, ...] = (),
    sid_uri: str = "",
) -> tuple[bytes, rsa.RSAPrivateKey]:
    """Return a DER PKCS#10 request and private key with optional UPN and SID SAN entries.

    UPN uses Windows otherName; sid_uri uses uniformResourceIdentifier without 'url='.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=DEFAULT_RSA_KEY_SIZE)
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    )
    san: list[x509.GeneralName] = []
    if upn:
        san.append(x509.OtherName(UPN_OID, _der_utf8_string(upn)))
    if sid_uri:
        san.append(x509.UniformResourceIdentifier(sid_uri))
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san), critical=False
        )
    if application_policies:
        # A CA that honours requester-supplied policies issues these in place of the
        # template EKUs; a patched CA ignores the extension (CVE-2024-49019).
        policies = x509.CertificatePolicies(
            [
                x509.PolicyInformation(x509.ObjectIdentifier(oid), None)
                for oid in application_policies
            ]
        )
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(APPLICATION_POLICY_EXTENSION_OID), policies.public_bytes()
            ),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER), key


def is_encodable_oid(value: str) -> bool:
    """Whether a dotted OID can be DER-encoded; 1.40 and oversized arcs look right but cannot."""
    try:
        x509.ObjectIdentifier(value)
    except ValueError:
        return False
    return True


def issued_application_policies(certificate: bytes) -> tuple[str, ...]:
    """The application policy OIDs a DER certificate carries; empty when the CA omitted them.

    Raises ValueError when the extension is present but is not a policy list.
    """
    try:
        extension = x509.load_der_x509_certificate(certificate).extensions.get_extension_for_oid(
            x509.ObjectIdentifier(APPLICATION_POLICY_EXTENSION_OID)
        )
    except x509.ExtensionNotFound:
        return ()
    if not isinstance(extension.value, x509.UnrecognizedExtension):
        return ()
    try:
        policies, _ = der_decode(extension.value.value, asn1Spec=rfc5280.CertificatePolicies())
    except PyAsn1Error as exc:
        raise ValueError("The certificate's application policies extension is malformed") from exc
    return tuple(str(item["policyIdentifier"]) for item in policies)


def load_agent_pfx(data: bytes, password: str) -> tuple[bytes, rsa.RSAPrivateKey]:
    """Return (DER certificate, RSA key) from a PKCS#12, ready to sign a CMC request."""
    key, certificate, _ = pkcs12.load_key_and_certificates(
        data, password.encode() if password else None
    )
    if certificate is None or not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("PKCS#12 file holds no certificate and RSA private key pair")
    return certificate.public_bytes(serialization.Encoding.DER), key


def build_pfx(certificate: bytes, key: rsa.RSAPrivateKey, password: str) -> bytes:
    """Package a DER certificate and its key as PKCS#12."""
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password
        else serialization.NoEncryption()
    )
    return pkcs12.serialize_key_and_certificates(
        name=None,
        key=key,
        cert=x509.load_der_x509_certificate(certificate),
        cas=None,
        encryption_algorithm=encryption,
    )


def private_key_pem(key: rsa.RSAPrivateKey) -> bytes:
    """Serialize an unencrypted PKCS#8 PEM, for a key whose request is not yet issued."""
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def load_private_key_pem(data: bytes) -> rsa.RSAPrivateKey:
    """Read back a key written by private_key_pem(); raises ValueError if it is not an RSA key."""
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Not an unencrypted PKCS#8 PEM holding an RSA private key")
    return key


def load_pfx(data: bytes, password: str) -> tuple[bytes, bytes]:
    """Return (PEM certificate, PEM private key) from a PKCS#12 file."""
    key, certificate, _ = pkcs12.load_key_and_certificates(
        data, password.encode() if password else None
    )
    if key is None or certificate is None:
        raise ValueError("PKCS#12 file holds no certificate and private key pair")
    return (
        certificate.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def load_pfx_der(data: bytes, password: str) -> tuple[bytes, bytes]:
    """Return (DER certificate, DER PKCS#8 private key) from a PKCS#12 file."""
    key, certificate, _ = pkcs12.load_key_and_certificates(
        data, password.encode() if password else None
    )
    if key is None or certificate is None:
        raise ValueError("PKCS#12 file holds no certificate and private key pair")
    return (
        certificate.public_bytes(serialization.Encoding.DER),
        key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def load_certificate_der(data: bytes) -> bytes:
    """Return the DER of a certificate given as PEM or DER; raises ValueError if it is neither."""
    if data.lstrip().startswith(b"-----BEGIN"):
        certificate = x509.load_pem_x509_certificate(data)
    else:
        certificate = x509.load_der_x509_certificate(data)
    return certificate.public_bytes(serialization.Encoding.DER)


def describe(certificate: bytes) -> tuple[str, datetime, str]:
    """Return (subject, notAfter, UPN) of a DER certificate; UPN is empty when absent."""
    parsed = x509.load_der_x509_certificate(certificate)
    return parsed.subject.rfc4514_string(), parsed.not_valid_after_utc, _upn(parsed)


def dns_name(certificate: bytes) -> str:
    """The first SAN dNSName of a DER certificate, as a computer template issues it, else ""."""
    names = _san_values(x509.load_der_x509_certificate(certificate), x509.DNSName)
    return str(names[0]) if names else ""


def describe_mapping(certificate: bytes) -> CertificateMapping:
    """Read certificate identities without verifying that a KDC accepts their mappings."""
    parsed = x509.load_der_x509_certificate(certificate)
    extension_sid, unreadable = _security_extension_sid(parsed)
    return CertificateMapping(
        subject=parsed.subject.rfc4514_string(),
        not_after=parsed.not_valid_after_utc,
        upn=_upn(parsed),
        san_uri_sid=_san_uri_sid(parsed),
        security_extension_sid=extension_sid,
        security_extension_unreadable=unreadable,
        common_name=next(
            (
                str(attribute.value)
                for attribute in parsed.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            ),
            "",
        ),
    )


def _upn(certificate: x509.Certificate) -> str:
    for name in _san_values(certificate, x509.OtherName):
        if name.type_id == UPN_OID:
            # The value is a DER UTF8String: tag, length header, then the text.
            return _decode_der_utf8_string(name.value)
    return ""


def _san_uri_sid(certificate: x509.Certificate) -> str:
    """The SID from a SAN uniformResourceIdentifier of the KDC's literal form, else ""."""
    for uri in _san_values(certificate, x509.UniformResourceIdentifier):
        if uri.startswith(SID_SAN_URI_PREFIX):
            return str(uri[len(SID_SAN_URI_PREFIX) :])
    return ""


def _san_values(certificate: x509.Certificate, kind: type) -> list:  # type: ignore[type-arg]
    try:
        extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
    except x509.ExtensionNotFound:
        return []
    san = extension.value
    assert isinstance(san, x509.SubjectAlternativeName)
    return san.get_values_for_type(kind)


def _security_extension_sid(certificate: x509.Certificate) -> tuple[str, bool]:
    """Return (SID, unreadable) from szOID_NTDS_CA_SECURITY_EXT.

    Return ("", False) if absent, or ("", True) if present but unreadable.
    """
    try:
        extension = certificate.extensions.get_extension_for_oid(SECURITY_EXTENSION_OID)
    except x509.ExtensionNotFound:
        return "", False
    value = extension.value
    assert isinstance(value, x509.UnrecognizedExtension)
    raw = value.value  # UnrecognizedExtension.value is the raw DER content.
    try:
        general_names, _ = der_decode(raw, asn1Spec=rfc5280.GeneralNames())
        for general_name in general_names:
            other = general_name.getComponentByName("otherName")
            if other is None or other.hasValue() is False:
                continue
            if str(other.getComponentByName("type-id")) != NTDS_OBJECTSID_OID:
                continue
            # value is [0] EXPLICIT; its DER is an OCTET STRING wrapping the SID text.
            octets = _unwrap_octet_string(bytes(other.getComponentByName("value")))
            if octets is not None:
                return octets.decode("ascii", "replace"), False
    except Exception:  # noqa: BLE001 - malformed extension from the CA, reported as such
        return "", True
    return "", True


def _unwrap_octet_string(data: bytes) -> bytes | None:
    """Return the content of an OCTET STRING, peeling one explicit [0] tag if present."""
    if not data:
        return None
    tag, value, _ = _read_tlv(data, 0)
    if tag == 0xA0:  # [0] EXPLICIT wrapper around the OCTET STRING
        tag, value, _ = _read_tlv(value, 0)
    return value if tag == 0x04 else None


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one DER tag-length-value triple, returning (tag, value, next offset)."""
    tag = data[offset]
    length = data[offset + 1]
    cursor = offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[cursor : cursor + count], "big")
        cursor += count
    return tag, data[cursor : cursor + length], cursor + length


def _der_utf8_string(value: str) -> bytes:
    raw = value.encode()
    if len(raw) < 0x80:
        return bytes((0x0C, len(raw))) + raw
    length = len(raw).to_bytes((len(raw).bit_length() + 7) // 8, "big")
    return bytes((0x0C, 0x80 | len(length))) + length + raw


def _decode_der_utf8_string(value: bytes) -> str:
    if len(value) < 2 or value[0] != 0x0C:
        return ""
    length = value[1]
    offset = 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(value[2 : 2 + count], "big")
        offset = 2 + count
    return value[offset : offset + length].decode(errors="replace")
