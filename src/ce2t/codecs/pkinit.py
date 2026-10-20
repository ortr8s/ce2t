"""PKINIT (RFC 4556) request building and reply parsing; no network or directory access.

impacket 0.13 carries the AS-REQ/AS-REP ASN.1 and the Kerberos crypto tables but none of the
PKINIT pre-authentication machinery, so this module supplies it: the PA-PK-AS-REQ padata (a CMS
SignedData over an AuthPack, with an ephemeral Diffie-Hellman public value), the PA-PK-AS-REP
parser, and the RFC 4556 key derivation that turns the shared DH secret into the AS reply key.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import os

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509 import load_der_x509_certificate
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import namedtype, tag, univ, useful
from pyasn1_modules import rfc5280, rfc5652

# RFC 2409 Second Oakley Group (1024-bit MODP); g = 2, q = (p - 1) / 2. Windows KDCs accept it,
# and plain modular exponentiation avoids cryptography's deprecated finite-field DH.
_MODP_1024_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
_MODP_1024_G = 2
_MODP_1024_Q = (_MODP_1024_P - 1) // 2
_P_BYTES = (_MODP_1024_P.bit_length() + 7) // 8

# OIDs (RFC 4556 §3.2.1, RFC 5652, RFC 3279).
_ID_PKINIT_AUTHDATA = univ.ObjectIdentifier("1.3.6.1.5.2.3.1")
_ID_PKINIT_DHKEYDATA = univ.ObjectIdentifier("1.3.6.1.5.2.3.2")
_ID_SIGNED_DATA = univ.ObjectIdentifier("1.2.840.113549.1.7.2")
_ID_SHA256 = univ.ObjectIdentifier("2.16.840.1.101.3.4.2.1")
_ID_SHA256_WITH_RSA = univ.ObjectIdentifier("1.2.840.113549.1.1.11")
_ID_DH_PUBLIC_NUMBER = univ.ObjectIdentifier("1.2.840.10046.2.1")
_ID_CONTENT_TYPE = univ.ObjectIdentifier("1.2.840.113549.1.9.3")
_ID_MESSAGE_DIGEST = univ.ObjectIdentifier("1.2.840.113549.1.9.4")


def _ctx(number: int, constructed: bool = True) -> tag.Tag:
    cls = tag.tagFormatConstructed if constructed else tag.tagFormatSimple
    return tag.Tag(tag.tagClassContext, cls, number)


class _PKAuthenticator(univ.Sequence):  # type: ignore[misc]
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("cusec", univ.Integer().subtype(explicitTag=_ctx(0))),
        namedtype.NamedType("ctime", useful.GeneralizedTime().subtype(explicitTag=_ctx(1))),
        namedtype.NamedType("nonce", univ.Integer().subtype(explicitTag=_ctx(2))),
        namedtype.OptionalNamedType(
            "paChecksum", univ.OctetString().subtype(explicitTag=_ctx(3))
        ),
    )


class _AuthPack(univ.Sequence):  # type: ignore[misc]
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            "pkAuthenticator", _PKAuthenticator().subtype(explicitTag=_ctx(0))
        ),
        namedtype.OptionalNamedType(
            "clientPublicValue",
            rfc5280.SubjectPublicKeyInfo().subtype(explicitTag=_ctx(1)),
        ),
    )


class _PaPkAsReq(univ.Sequence):  # type: ignore[misc]
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            "signedAuthPack", univ.OctetString().subtype(implicitTag=_ctx(0, False))
        ),
    )


class _DomainParameters(univ.Sequence):  # type: ignore[misc]
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("p", univ.Integer()),
        namedtype.NamedType("g", univ.Integer()),
        namedtype.NamedType("q", univ.Integer()),
    )


class _KdcDhKeyInfo(univ.Sequence):  # type: ignore[misc]
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("subjectPublicKey", univ.BitString().subtype(explicitTag=_ctx(0))),
        namedtype.NamedType("nonce", univ.Integer().subtype(explicitTag=_ctx(1))),
        namedtype.OptionalNamedType(
            "dhKeyExpiration", useful.GeneralizedTime().subtype(explicitTag=_ctx(2))
        ),
    )


class _DhRepInfo(univ.Sequence):  # type: ignore[misc]
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            "dhSignedData", univ.OctetString().subtype(implicitTag=_ctx(0, False))
        ),
        namedtype.OptionalNamedType(
            "serverDHNonce", univ.OctetString().subtype(explicitTag=_ctx(1))
        ),
    )


class _PaPkAsRep(univ.Choice):  # type: ignore[misc]
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("dhInfo", _DhRepInfo().subtype(explicitTag=_ctx(0))),
        namedtype.NamedType(
            "encKeyPack", univ.OctetString().subtype(implicitTag=_ctx(1, False))
        ),
    )


def load_private_key(der: bytes) -> rsa.RSAPrivateKey:
    """Load a DER PKCS#8 private key; PKINIT signing requires an RSA key."""
    key = serialization.load_der_private_key(der, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("PKINIT requires an RSA private key")
    return key


class DiffieHellman:
    """An ephemeral DH key over the MODP-1024 group, used only for one AS exchange."""

    def __init__(self, private: int | None = None) -> None:
        self.p = _MODP_1024_P
        self.g = _MODP_1024_G
        self.q = _MODP_1024_Q
        # A private value in [2, q - 1]; the default draws fresh randomness for each exchange.
        if private is None:
            private = int.from_bytes(os.urandom(32), "big") % (self.q - 2) + 2
        if not 2 <= private < self.q:
            raise ValueError("Invalid DH private value")
        self.private = private
        self.public = pow(self.g, self.private, self.p)

    def shared_secret(self, server_public: int) -> bytes:
        """ZZ: the shared secret, left-padded to the modulus length (RFC 4556 §3.2.3.1)."""
        if not 2 <= server_public <= self.p - 2 or pow(server_public, self.q, self.p) != 1:
            raise ValueError("Invalid KDC DH public value")
        return pow(server_public, self.private, self.p).to_bytes(_P_BYTES, "big")


def build_pa_pk_as_req(
    certificate_der: bytes,
    private_key: rsa.RSAPrivateKey,
    request_body_der: bytes,
    nonce: int,
    ctime: str,
    cusec: int,
    diffie_hellman: DiffieHellman,
) -> bytes:
    """Return the DER PA-PK-AS-REQ padata value for an AS-REQ that carries request_body_der."""
    checksum = hashlib.sha1(request_body_der).digest()  # noqa: S324 - RFC 4556 fixes SHA-1 here

    authenticator = _PKAuthenticator()
    authenticator["cusec"] = cusec
    authenticator["ctime"] = ctime
    authenticator["nonce"] = nonce
    authenticator["paChecksum"] = checksum

    auth_pack = _AuthPack()
    # Both fields carry explicit context tags, so the stored value must be re-tagged to match.
    auth_pack["pkAuthenticator"] = authenticator.subtype(explicitTag=_ctx(0), cloneValueFlag=True)
    auth_pack["clientPublicValue"] = _client_public_value(diffie_hellman).subtype(
        explicitTag=_ctx(1), cloneValueFlag=True
    )
    auth_pack_der = der_encode(auth_pack)

    signed_data = _sign(auth_pack_der, certificate_der, private_key)
    content_info = rfc5652.ContentInfo()
    content_info["contentType"] = _ID_SIGNED_DATA
    content_info["content"] = univ.Any(der_encode(signed_data))

    request = _PaPkAsReq()
    request["signedAuthPack"] = der_encode(content_info)
    return bytes(der_encode(request))


def _decode_complete(data: bytes, spec):  # type: ignore[no-untyped-def]
    value, trailing = der_decode(data, asn1Spec=spec)
    if trailing:
        raise ValueError("Trailing data in PKINIT DER")
    return value


def validate_kdc_certificate(certificate_der: bytes) -> rsa.RSAPublicKey:
    """Validate a directly trusted KDC certificate, provisioned out of band for this realm.

    This is certificate pinning, not discovery or CA path building. The caller must bind
    the pin to the intended KDC/realm. Certificates carried by CMS never establish trust.
    """
    cert = load_der_x509_certificate(certificate_der)
    now = datetime.datetime.now(datetime.UTC)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise ValueError("Pinned KDC certificate is outside its validity period")
    supported_critical = (x509.BasicConstraints, x509.KeyUsage, x509.ExtendedKeyUsage,
                          x509.SubjectAlternativeName)
    for extension in cert.extensions:
        if extension.critical and not isinstance(extension.value, supported_critical):
            raise ValueError("Unsupported critical KDC certificate extension")
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
            raise ValueError("KDC certificate cannot sign")
    except x509.ExtensionNotFound:
        pass
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("KDC certificate has no extended key usage") from exc
    # RFC 4556 KDC authentication; Windows also uses Server Authentication (Appendix C).
    if not any(x509.ObjectIdentifier(oid) in eku for oid in
               ("1.3.6.1.5.2.3.5", "1.3.6.1.5.5.7.3.1")):
        raise ValueError("Certificate is not suitable for KDC authentication")
    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Only RSA KDC signature keys are supported")
    return public_key


def _verify_kdc_signed_data(signed_data, certificate_der: bytes) -> bytes:  # type: ignore[no-untyped-def]
    public_key = validate_kdc_certificate(certificate_der)
    encap = signed_data["encapContentInfo"]
    if encap["eContentType"] != _ID_PKINIT_DHKEYDATA:
        raise ValueError("PA-PK-AS-REP does not carry DH key data")
    content = bytes(encap["eContent"])
    if len(signed_data["signerInfos"]) != 1:
        raise ValueError("Expected one KDC signer")
    signer = signed_data["signerInfos"][0]
    if signer["sid"].getName() != "issuerAndSerialNumber" or (
        der_encode(signer["sid"]["issuerAndSerialNumber"])
        != der_encode(_issuer_and_serial(certificate_der))
    ):
        raise ValueError("KDC signer does not match the pinned certificate")
    algorithms = {
        "1.3.14.3.2.26": (hashes.SHA1(), "1.2.840.113549.1.1.5"),  # noqa: S303 - verify legacy KDC sigs
        "2.16.840.1.101.3.4.2.1": (hashes.SHA256(), "1.2.840.113549.1.1.11"),
        "2.16.840.1.101.3.4.2.2": (hashes.SHA384(), "1.2.840.113549.1.1.12"),
        "2.16.840.1.101.3.4.2.3": (hashes.SHA512(), "1.2.840.113549.1.1.13"),
    }
    digest_oid = str(signer["digestAlgorithm"]["algorithm"])
    if digest_oid not in algorithms:
        raise ValueError("Unsupported KDC digest algorithm")
    algorithm, signature_oid = algorithms[digest_oid]
    if str(signer["signatureAlgorithm"]["algorithm"]) not in (
        "1.2.840.113549.1.1.1", signature_oid
    ):
        raise ValueError("Unsupported KDC signature algorithm")
    if digest_oid not in {str(a["algorithm"]) for a in signed_data["digestAlgorithms"]}:
        raise ValueError("KDC digest algorithm is absent from SignedData")
    attributes = rfc5652.SignedAttributes()
    values = {}
    for index, attribute in enumerate(signer["signedAttrs"]):
        oid = str(attribute["attrType"])
        if oid in values or len(attribute["attrValues"]) != 1:
            raise ValueError("Duplicate or multi-valued KDC signed attribute")
        values[oid] = bytes(attribute["attrValues"][0])
        attributes.setComponentByPosition(index, attribute)
    if str(_ID_CONTENT_TYPE) not in values or str(_ID_MESSAGE_DIGEST) not in values:
        raise ValueError("Missing KDC signed attributes")
    content_type = _decode_complete(values[str(_ID_CONTENT_TYPE)], univ.ObjectIdentifier())
    digest = _decode_complete(values[str(_ID_MESSAGE_DIGEST)], univ.OctetString())
    hasher = hashes.Hash(algorithm)
    hasher.update(content)
    if content_type != _ID_PKINIT_DHKEYDATA or not hmac.compare_digest(
        bytes(digest), hasher.finalize()
    ):
        raise ValueError("KDC signed content digest or type does not match")
    try:
        public_key.verify(bytes(signer["signature"]), der_encode(attributes),
                          padding.PKCS1v15(), algorithm)
    except InvalidSignature as exc:
        raise ValueError("KDC signature verification failed") from exc
    return content


def _dh_key_content(signed_data) -> bytes:  # type: ignore[no-untyped-def]
    """The KDCDHKeyInfo bytes from a SignedData, without authenticating the signer."""
    encap = signed_data["encapContentInfo"]
    if encap["eContentType"] != _ID_PKINIT_DHKEYDATA:
        raise ValueError("PA-PK-AS-REP does not carry DH key data")
    return bytes(encap["eContent"])


def parse_pa_pk_as_rep(
    padata_value: bytes, *, expected_nonce: int, kdc_certificate_der: bytes = b""
) -> int:
    """Return the KDC's fresh DH public value from a PA-PK-AS-REP.

    When kdc_certificate_der is given, the reply's CMS signature is verified against that
    pinned certificate; otherwise the KDC is not authenticated (as other PKINIT clients do by
    default). The nonce is always bound to the request and the DH value is always validated.
    """
    reply = _decode_complete(padata_value, _PaPkAsRep())
    if reply.getName() != "dhInfo":
        raise ValueError("The KDC did not use Diffie-Hellman key agreement")
    dh_info = reply["dhInfo"]
    # We never send clientDHNonce, so key reuse was not negotiated.
    if dh_info["serverDHNonce"].hasValue():
        raise ValueError("Unsolicited KDC DH key reuse")
    content_info = _decode_complete(bytes(dh_info["dhSignedData"]), rfc5652.ContentInfo())
    if content_info["contentType"] != _ID_SIGNED_DATA:
        raise ValueError("Expected KDC CMS SignedData")
    signed_data = _decode_complete(bytes(content_info["content"]), rfc5652.SignedData())
    if kdc_certificate_der:
        content = _verify_kdc_signed_data(signed_data, kdc_certificate_der)
    else:
        content = _dh_key_content(signed_data)
    key_info = _decode_complete(content, _KdcDhKeyInfo())
    if key_info["dhKeyExpiration"].hasValue() or int(key_info["nonce"]) != expected_nonce:
        raise ValueError("KDC DH nonce does not match the fresh request")
    public_der = _bitstring_bytes(key_info["subjectPublicKey"])
    return int(_decode_complete(public_der, univ.Integer()))


def octetstring2key(shared_secret: bytes, key_size: int) -> bytes:
    """RFC 4556 §3.2.3.1 K-truncate: concatenated SHA-1 blocks keyed by an incrementing counter."""
    output = bytearray()
    counter = 0
    while len(output) < key_size:
        output += hashlib.sha1(bytes((counter,)) + shared_secret).digest()  # noqa: S324
        counter += 1
    return bytes(output[:key_size])



def _sign(
    content_der: bytes, certificate_der: bytes, private_key: rsa.RSAPrivateKey
) -> rfc5652.SignedData:
    digest = hashlib.sha256(content_der).digest()

    signed_attrs = rfc5652.SignedAttributes()
    signed_attrs.setComponentByPosition(
        0, _attribute(_ID_CONTENT_TYPE, der_encode(_ID_PKINIT_AUTHDATA))
    )
    signed_attrs.setComponentByPosition(
        1, _attribute(_ID_MESSAGE_DIGEST, der_encode(univ.OctetString(digest)))
    )
    # The signature covers the attributes DER-encoded as an explicit SET OF (RFC 5652 §5.4).
    signature = private_key.sign(der_encode(signed_attrs), padding.PKCS1v15(), hashes.SHA256())

    signer_info = rfc5652.SignerInfo()
    signer_info["version"] = 1
    signer_info["sid"]["issuerAndSerialNumber"] = _issuer_and_serial(certificate_der)
    signer_info["digestAlgorithm"] = _algorithm(_ID_SHA256)
    signer_info["signedAttrs"] = signed_attrs.subtype(
        implicitTag=_ctx(0), cloneValueFlag=True
    )
    signer_info["signatureAlgorithm"] = _algorithm(_ID_SHA256_WITH_RSA)
    signer_info["signature"] = signature

    encap = rfc5652.EncapsulatedContentInfo()
    encap["eContentType"] = _ID_PKINIT_AUTHDATA
    encap["eContent"] = content_der

    signed_data = rfc5652.SignedData()
    signed_data["version"] = 3
    signed_data["digestAlgorithms"].setComponentByPosition(0, _algorithm(_ID_SHA256))
    signed_data["encapContentInfo"] = encap
    certificates = rfc5652.CertificateSet().subtype(implicitTag=_ctx(0))
    certificate, _ = der_decode(certificate_der, asn1Spec=rfc5280.Certificate())
    certificates.setComponentByPosition(0, _certificate_choice(certificate))
    signed_data["certificates"] = certificates
    signed_data["signerInfos"].setComponentByPosition(0, signer_info)
    return signed_data


def _attribute(oid: univ.ObjectIdentifier, value_der: bytes) -> rfc5652.Attribute:
    attribute = rfc5652.Attribute()
    attribute["attrType"] = oid
    attribute["attrValues"].setComponentByPosition(0, univ.Any(value_der))
    return attribute


def _algorithm(oid: univ.ObjectIdentifier) -> rfc5280.AlgorithmIdentifier:
    algorithm = rfc5280.AlgorithmIdentifier()
    algorithm["algorithm"] = oid
    return algorithm


def _issuer_and_serial(certificate_der: bytes) -> rfc5652.IssuerAndSerialNumber:
    parsed = load_der_x509_certificate(certificate_der)
    tbs, _ = der_decode(certificate_der, asn1Spec=rfc5280.Certificate())
    issuer_and_serial = rfc5652.IssuerAndSerialNumber()
    issuer_and_serial["issuer"] = tbs["tbsCertificate"]["issuer"]
    issuer_and_serial["serialNumber"] = parsed.serial_number
    return issuer_and_serial


def _certificate_choice(certificate: rfc5280.Certificate) -> rfc5652.CertificateChoices:
    choice = rfc5652.CertificateChoices()
    choice["certificate"] = certificate
    return choice


def _client_public_value(diffie_hellman: DiffieHellman) -> rfc5280.SubjectPublicKeyInfo:
    parameters = _DomainParameters()
    parameters["p"] = diffie_hellman.p
    parameters["g"] = diffie_hellman.g
    parameters["q"] = diffie_hellman.q

    algorithm = rfc5280.AlgorithmIdentifier()
    algorithm["algorithm"] = _ID_DH_PUBLIC_NUMBER
    algorithm["parameters"] = univ.Any(der_encode(parameters))

    info = rfc5280.SubjectPublicKeyInfo()
    info["algorithm"] = algorithm
    # subjectPublicKey is a BIT STRING wrapping the DER INTEGER of the client's DH public value.
    info["subjectPublicKey"] = _bytes_to_bitstring(der_encode(univ.Integer(diffie_hellman.public)))
    return info


def _bytes_to_bitstring(data: bytes) -> univ.BitString:
    return univ.BitString(hexValue=data.hex())


def _bitstring_bytes(bit_string: univ.BitString) -> bytes:
    if len(bit_string) % 8:
        raise ValueError("Non-octet-aligned DH public key")
    bits = tuple(bit_string)
    return bytes(
        int("".join(str(bit) for bit in bits[i : i + 8]), 2) for i in range(0, len(bits), 8)
    )
