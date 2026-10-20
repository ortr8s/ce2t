from __future__ import annotations

import datetime
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import univ
from pyasn1_modules import rfc5652

from ce2t.codecs import pkinit
from ce2t.models.constants import (
    CMS_CONTENT_TYPE_OID,
    CMS_MESSAGE_DIGEST_OID,
    CMS_SIGNED_DATA_OID,
    PKINIT_AUTHDATA_OID,
    PKINIT_DHKEYDATA_OID,
    SHA256_OID,
    SHA256_WITH_RSA_OID,
)


def _cert_and_key() -> tuple[bytes, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tester")])
    now = datetime.datetime(2020, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1234567)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER), key


_ID_PKINIT_KP_KDC = x509.ObjectIdentifier("1.3.6.1.5.2.3.5")


def _kdc_cert_and_key() -> tuple[bytes, rsa.RSAPrivateKey]:
    """A KDC signing certificate: RSA, digitalSignature, and the PKINIT KDC EKU."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dc.example.test")])
    now = datetime.datetime(2020, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([_ID_PKINIT_KP_KDC]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER), key


def _signed_dh_reply(
    kdc_cert_der: bytes, kdc_key: rsa.RSAPrivateKey, public: int, nonce: int
) -> bytes:
    """A PA-PK-AS-REP whose KDCDHKeyInfo is CMS-signed by the KDC key, as a KDC would return."""
    key_info = pkinit._KdcDhKeyInfo()
    key_info["subjectPublicKey"] = pkinit._bytes_to_bitstring(
        der_encode(univ.Integer(public))
    ).subtype(explicitTag=pkinit._ctx(0))
    key_info["nonce"] = univ.Integer(nonce).subtype(explicitTag=pkinit._ctx(1))
    econtent = der_encode(key_info)

    signed_attrs = rfc5652.SignedAttributes()
    signed_attrs.setComponentByPosition(
        0,
        pkinit._attribute(
            CMS_CONTENT_TYPE_OID, der_encode(univ.ObjectIdentifier(PKINIT_DHKEYDATA_OID))
        ),
    )
    digest = univ.OctetString(hashlib.sha256(econtent).digest())
    signed_attrs.setComponentByPosition(
        1, pkinit._attribute(CMS_MESSAGE_DIGEST_OID, der_encode(digest))
    )
    signature = kdc_key.sign(der_encode(signed_attrs), padding.PKCS1v15(), hashes.SHA256())

    signer = rfc5652.SignerInfo()
    signer["version"] = 1
    signer["sid"]["issuerAndSerialNumber"] = pkinit._issuer_and_serial(kdc_cert_der)
    signer["digestAlgorithm"] = pkinit._algorithm(SHA256_OID)
    signer["signedAttrs"] = signed_attrs.subtype(implicitTag=pkinit._ctx(0), cloneValueFlag=True)
    signer["signatureAlgorithm"] = pkinit._algorithm(SHA256_WITH_RSA_OID)
    signer["signature"] = signature

    encap = rfc5652.EncapsulatedContentInfo()
    encap["eContentType"] = PKINIT_DHKEYDATA_OID
    encap["eContent"] = econtent
    signed = rfc5652.SignedData()
    signed["version"] = 3
    signed["digestAlgorithms"].setComponentByPosition(0, pkinit._algorithm(SHA256_OID))
    signed["encapContentInfo"] = encap
    signed["signerInfos"].setComponentByPosition(0, signer)

    content = rfc5652.ContentInfo()
    content["contentType"] = CMS_SIGNED_DATA_OID
    content["content"] = univ.Any(der_encode(signed))
    dh_rep = pkinit._DhRepInfo()
    dh_rep["dhSignedData"] = der_encode(content)
    reply = pkinit._PaPkAsRep()
    reply["dhInfo"] = dh_rep.subtype(explicitTag=pkinit._ctx(0), cloneValueFlag=True)
    return der_encode(reply)


def test_request_is_a_cms_signed_authpack_the_key_can_verify() -> None:
    certificate, key = _cert_and_key()
    body = b"the-kdc-req-body"
    dh = pkinit.DiffieHellman()
    padata = pkinit.build_pa_pk_as_req(certificate, key, body, 7, "20260101000000Z", 9, dh)

    request, _ = der_decode(padata, asn1Spec=pkinit._PaPkAsReq())
    content, _ = der_decode(bytes(request["signedAuthPack"]), asn1Spec=rfc5652.ContentInfo())
    assert str(content["contentType"]) == CMS_SIGNED_DATA_OID
    signed, _ = der_decode(bytes(content["content"]), asn1Spec=rfc5652.SignedData())
    assert str(signed["encapContentInfo"]["eContentType"]) == PKINIT_AUTHDATA_OID

    signer = signed["signerInfos"][0]
    attributes = rfc5652.SignedAttributes()
    for index in range(len(signer["signedAttrs"])):
        attributes.setComponentByPosition(index, signer["signedAttrs"][index])
    # The signature over the re-encoded SET OF of signed attributes verifies with the cert key.
    key.public_key().verify(
        bytes(signer["signature"]), der_encode(attributes), padding.PKCS1v15(), hashes.SHA256()
    )


def test_pachecksum_covers_the_request_body_and_digest_covers_the_authpack() -> None:
    certificate, key = _cert_and_key()
    body = b"another-body"
    dh = pkinit.DiffieHellman()
    padata = pkinit.build_pa_pk_as_req(certificate, key, body, 1, "20260101000000Z", 0, dh)

    request, _ = der_decode(padata, asn1Spec=pkinit._PaPkAsReq())
    content, _ = der_decode(bytes(request["signedAuthPack"]), asn1Spec=rfc5652.ContentInfo())
    signed, _ = der_decode(bytes(content["content"]), asn1Spec=rfc5652.SignedData())
    econtent = bytes(signed["encapContentInfo"]["eContent"])

    auth_pack, _ = der_decode(econtent, asn1Spec=pkinit._AuthPack())
    assert bytes(auth_pack["pkAuthenticator"]["paChecksum"]) == hashlib.sha1(body).digest()  # noqa: S324

    digest = next(
        bytes(der_decode(bytes(a["attrValues"][0]), asn1Spec=univ.OctetString())[0])
        for a in signed["signerInfos"][0]["signedAttrs"]
        if str(a["attrType"]) == CMS_MESSAGE_DIGEST_OID
    )
    assert digest == hashlib.sha256(econtent).digest()


def test_client_dh_public_value_is_embedded_in_the_request() -> None:
    certificate, key = _cert_and_key()
    dh = pkinit.DiffieHellman()
    padata = pkinit.build_pa_pk_as_req(certificate, key, b"b", 1, "20260101000000Z", 0, dh)

    request, _ = der_decode(padata, asn1Spec=pkinit._PaPkAsReq())
    content, _ = der_decode(bytes(request["signedAuthPack"]), asn1Spec=rfc5652.ContentInfo())
    signed, _ = der_decode(bytes(content["content"]), asn1Spec=rfc5652.SignedData())
    auth_pack, _ = der_decode(
        bytes(signed["encapContentInfo"]["eContent"]), asn1Spec=pkinit._AuthPack()
    )
    public_der = pkinit._bitstring_bytes(auth_pack["clientPublicValue"]["subjectPublicKey"])
    public_value, _ = der_decode(public_der, asn1Spec=univ.Integer())
    assert int(public_value) == dh.public


def test_diffie_hellman_shared_secret_is_symmetric_and_modulus_sized() -> None:
    client = pkinit.DiffieHellman()
    server = pkinit.DiffieHellman()
    assert client.shared_secret(server.public) == server.shared_secret(client.public)
    assert len(client.shared_secret(server.public)) == 128  # 1024-bit modulus


def test_reply_parse_authenticates_the_kdc_and_recovers_the_dh_public_value() -> None:
    kdc_cert, kdc_key = _kdc_cert_and_key()
    server = pkinit.DiffieHellman()
    reply = _signed_dh_reply(kdc_cert, kdc_key, server.public, nonce=777)
    assert (
        pkinit.parse_pa_pk_as_rep(reply, expected_nonce=777, kdc_certificate_der=kdc_cert)
        == server.public
    )


def test_reply_parse_without_a_pinned_cert_skips_authentication() -> None:
    kdc_cert, kdc_key = _kdc_cert_and_key()
    server = pkinit.DiffieHellman()
    reply = _signed_dh_reply(kdc_cert, kdc_key, server.public, nonce=11)
    # No kdc_certificate_der: the signer is not authenticated, but the DH value still parses.
    assert pkinit.parse_pa_pk_as_rep(reply, expected_nonce=11) == server.public


def test_reply_parse_without_a_pinned_cert_still_binds_the_nonce() -> None:
    kdc_cert, kdc_key = _kdc_cert_and_key()
    server = pkinit.DiffieHellman()
    reply = _signed_dh_reply(kdc_cert, kdc_key, server.public, nonce=1)
    with pytest.raises(ValueError, match="nonce"):
        pkinit.parse_pa_pk_as_rep(reply, expected_nonce=2)


def test_reply_parse_rejects_a_nonce_that_does_not_match_the_request() -> None:
    kdc_cert, kdc_key = _kdc_cert_and_key()
    server = pkinit.DiffieHellman()
    reply = _signed_dh_reply(kdc_cert, kdc_key, server.public, nonce=1)
    with pytest.raises(ValueError, match="nonce"):
        pkinit.parse_pa_pk_as_rep(reply, expected_nonce=2, kdc_certificate_der=kdc_cert)


def test_reply_parse_rejects_a_signature_from_a_different_kdc_certificate() -> None:
    kdc_cert, kdc_key = _kdc_cert_and_key()
    other_cert, _ = _kdc_cert_and_key()
    server = pkinit.DiffieHellman()
    reply = _signed_dh_reply(kdc_cert, kdc_key, server.public, nonce=5)
    # Pinned to a different certificate than the one that signed the reply.
    with pytest.raises(ValueError, match="signer does not match"):
        pkinit.parse_pa_pk_as_rep(reply, expected_nonce=5, kdc_certificate_der=other_cert)


def test_reply_parse_rejects_a_tampered_dh_value() -> None:
    kdc_cert, kdc_key = _kdc_cert_and_key()
    server = pkinit.DiffieHellman()
    reply = bytearray(_signed_dh_reply(kdc_cert, kdc_key, server.public, nonce=9))
    reply[-1] ^= 0xFF  # corrupt the signed KDCDHKeyInfo after signing
    with pytest.raises(ValueError, match="signature verification failed"):
        pkinit.parse_pa_pk_as_rep(bytes(reply), expected_nonce=9, kdc_certificate_der=kdc_cert)


def test_reply_parse_rejects_a_certificate_without_the_kdc_eku() -> None:
    non_kdc_cert, kdc_key = _cert_and_key()  # plain cert: no KDC/serverAuth EKU
    server = pkinit.DiffieHellman()
    reply = _signed_dh_reply(non_kdc_cert, kdc_key, server.public, nonce=3)
    with pytest.raises(ValueError, match="extended key usage"):
        pkinit.parse_pa_pk_as_rep(reply, expected_nonce=3, kdc_certificate_der=non_kdc_cert)


def test_reply_parse_rejects_the_rsa_transport_form() -> None:
    kdc_cert, _ = _kdc_cert_and_key()
    reply = pkinit._PaPkAsRep()
    reply["encKeyPack"] = b"\x00\x01"
    with pytest.raises(ValueError, match="Diffie-Hellman"):
        pkinit.parse_pa_pk_as_rep(der_encode(reply), expected_nonce=1, kdc_certificate_der=kdc_cert)


def test_octetstring2key_length_and_determinism() -> None:
    secret = b"\x11" * 128
    assert len(pkinit.octetstring2key(secret, 32)) == 32
    assert len(pkinit.octetstring2key(secret, 16)) == 16
    assert pkinit.octetstring2key(secret, 32) == pkinit.octetstring2key(secret, 32)
    # First block is SHA1(0x00 || secret); K-truncate keeps its leading bytes.
    assert pkinit.octetstring2key(secret, 16) == hashlib.sha1(b"\x00" + secret).digest()[:16]  # noqa: S324


def test_load_private_key_rejects_non_rsa() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ValueError, match="RSA"):
        pkinit.load_private_key(der)
