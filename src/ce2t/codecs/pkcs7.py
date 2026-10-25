"""Enrollment agent request building (MS-WCCE 3.2.1.4.2.1.4); no network or directory access.

A certificate requested for another account is submitted as a CMS SignedData over id-data whose
content is the PKCS#10 for that account, signed by an enrollment agent's certificate. The account
travels in a requestername name-value pair (MS-WCCE 2.2.2.7.10) among the signed attributes, so
the CA takes the subject from that account rather than from the authenticated session.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509 import load_der_x509_certificate
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import char, namedtype, tag, univ
from pyasn1_modules import rfc5280, rfc5652

from ce2t.models.constants import (
    APPLICATION_POLICY_EXTENSION_OID,
    CLIENT_AUTH_OID,
    CMS_DATA_OID,
    CMS_MESSAGE_DIGEST_OID,
    CMS_SIGNED_DATA_OID,
    ENROLLMENT_NAME_VALUE_PAIR_OID,
    SHA256_OID,
    SHA256_WITH_RSA_OID,
)

REQUESTER_NAME = "requestername"


def _ctx(number: int) -> tag.Tag:
    return tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, number)


class _NameValuePair(univ.Sequence):  # type: ignore[misc]
    # MS-WCCE 2.2.2.7.10. Both halves are null-terminated BMPStrings, as Windows sends them.
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("name", char.BMPString()),
        namedtype.NamedType("value", char.BMPString()),
    )


def build_on_behalf_of_request(
    csr: bytes, requester: str, agent_certificate: bytes, agent_key: rsa.RSAPrivateKey
) -> bytes:
    """Return a DER CMS SignedData submitting csr as a request made for requester.

    requester names the account as DOMAIN\\user, with the NetBIOS domain name; the CA rejects
    a fully qualified domain here.
    """
    signed_attrs = rfc5652.SignedAttributes()
    signed_attrs.setComponentByPosition(
        0,
        # The policy the agent signs under, as Windows names it on these requests.
        _attribute(
            APPLICATION_POLICY_EXTENSION_OID,
            der_encode(univ.ObjectIdentifier(CLIENT_AUTH_OID)),
        ),
    )
    signed_attrs.setComponentByPosition(
        1, _attribute(ENROLLMENT_NAME_VALUE_PAIR_OID, der_encode(_requester_pair(requester)))
    )
    signed_attrs.setComponentByPosition(
        2,
        _attribute(
            CMS_MESSAGE_DIGEST_OID, der_encode(univ.OctetString(hashlib.sha256(csr).digest()))
        ),
    )
    # The signature covers the attributes DER-encoded as an explicit SET OF (RFC 5652 §5.4).
    signature = agent_key.sign(der_encode(signed_attrs), padding.PKCS1v15(), hashes.SHA256())

    signer_info = rfc5652.SignerInfo()
    signer_info["version"] = 1
    signer_info["sid"]["issuerAndSerialNumber"] = _issuer_and_serial(agent_certificate)
    signer_info["digestAlgorithm"] = _algorithm(SHA256_OID)
    signer_info["signedAttrs"] = signed_attrs.subtype(implicitTag=_ctx(0), cloneValueFlag=True)
    signer_info["signatureAlgorithm"] = _algorithm(SHA256_WITH_RSA_OID)
    signer_info["signature"] = signature

    encap = rfc5652.EncapsulatedContentInfo()
    encap["eContentType"] = CMS_DATA_OID
    # The PKCS#10 travels as it was signed; re-encoding it would break its own signature.
    encap["eContent"] = csr

    signed_data = rfc5652.SignedData()
    signed_data["version"] = 3
    signed_data["digestAlgorithms"].setComponentByPosition(0, _algorithm(SHA256_OID))
    signed_data["encapContentInfo"] = encap
    certificates = rfc5652.CertificateSet().subtype(implicitTag=_ctx(0))
    certificate, _ = der_decode(agent_certificate, asn1Spec=rfc5280.Certificate())
    choice = rfc5652.CertificateChoices()
    choice["certificate"] = certificate
    certificates.setComponentByPosition(0, choice)
    signed_data["certificates"] = certificates
    signed_data["signerInfos"].setComponentByPosition(0, signer_info)

    content_info = rfc5652.ContentInfo()
    content_info["contentType"] = CMS_SIGNED_DATA_OID
    content_info["content"] = univ.Any(der_encode(signed_data))
    return bytes(der_encode(content_info))


def _requester_pair(requester: str) -> _NameValuePair:
    pair = _NameValuePair()
    pair["name"] = REQUESTER_NAME + "\0"
    pair["value"] = requester + "\0"
    return pair


def _attribute(oid: str, value_der: bytes) -> rfc5652.Attribute:
    attribute = rfc5652.Attribute()
    attribute["attrType"] = oid
    attribute["attrValues"].setComponentByPosition(0, univ.Any(value_der))
    return attribute


def _algorithm(oid: str) -> rfc5280.AlgorithmIdentifier:
    algorithm = rfc5280.AlgorithmIdentifier()
    algorithm["algorithm"] = oid
    # RFC 4055 requires the explicit NULL for sha256WithRSAEncryption, and Windows sends it
    # for the digest algorithms too.
    algorithm["parameters"] = der_encode(univ.Null(""))
    return algorithm


def _issuer_and_serial(certificate_der: bytes) -> rfc5652.IssuerAndSerialNumber:
    parsed = load_der_x509_certificate(certificate_der)
    decoded, _ = der_decode(certificate_der, asn1Spec=rfc5280.Certificate())
    issuer_and_serial = rfc5652.IssuerAndSerialNumber()
    issuer_and_serial["issuer"] = decoded["tbsCertificate"]["issuer"]
    issuer_and_serial["serialNumber"] = parsed.serial_number
    return issuer_and_serial
