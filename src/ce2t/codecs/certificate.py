"""PKCS#10 request building and PKCS#12 packaging; no network or directory access."""
from __future__ import annotations

from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1_modules import rfc5280

from ce2t.models.constants import APPLICATION_POLICY_EXTENSION_OID

# szOID_NT_PRINCIPAL_NAME: the otherName form a DC maps to an account (MS-WCCE 3.2.2.6.2.1.4.5.2).
UPN_OID = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
KEY_SIZE = 2048


def build_request(
    common_name: str, upn: str = "", application_policies: tuple[str, ...] = ()
) -> tuple[bytes, rsa.RSAPrivateKey]:
    """Return a DER PKCS#10 request and its private key, optionally naming a UPN in the SAN."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    )
    if upn:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.OtherName(UPN_OID, _der_utf8_string(upn))]
            ),
            critical=False,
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


def issued_application_policies(certificate: bytes) -> tuple[str, ...]:
    """The application policy OIDs a DER certificate carries; empty when the CA omitted them."""
    try:
        extension = x509.load_der_x509_certificate(certificate).extensions.get_extension_for_oid(
            x509.ObjectIdentifier(APPLICATION_POLICY_EXTENSION_OID)
        )
    except x509.ExtensionNotFound:
        return ()
    if not isinstance(extension.value, x509.UnrecognizedExtension):
        return ()
    policies, _ = der_decode(extension.value.value, asn1Spec=rfc5280.CertificatePolicies())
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


def _upn(certificate: x509.Certificate) -> str:
    try:
        extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
    except x509.ExtensionNotFound:
        return ""
    for name in extension.value.get_values_for_type(x509.OtherName):
        if name.type_id == UPN_OID:
            # The value is a DER UTF8String: tag, length header, then the text.
            return _decode_der_utf8_string(name.value)
    return ""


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
