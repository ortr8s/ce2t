from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import load_der_x509_certificate
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1_modules import rfc5652
from test_certificate_codec import self_sign

from ce2t.codecs.certificate import build_request
from ce2t.codecs.pkcs7 import REQUESTER_NAME, _NameValuePair, build_on_behalf_of_request
from ce2t.models.constants import (
    CMS_DATA_OID,
    CMS_MESSAGE_DIGEST_OID,
    CMS_SIGNED_DATA_OID,
    ENROLLMENT_NAME_VALUE_PAIR_OID,
)

REQUESTER = "LAB\\Administrator"


def agent_pair() -> tuple[bytes, object]:
    """A certificate and the key it was issued for, as an enrollment agent PFX would hold."""
    csr, key = build_request("agent")
    return self_sign(csr), key


def signed_data(blob: bytes) -> rfc5652.SignedData:
    content_info, _ = der_decode(blob, asn1Spec=rfc5652.ContentInfo())
    assert str(content_info["contentType"]) == CMS_SIGNED_DATA_OID
    decoded, _ = der_decode(bytes(content_info["content"]), asn1Spec=rfc5652.SignedData())
    return decoded


def inner_request(blob: bytes) -> bytes | None:
    """The PKCS#10 a request wraps, or None when blob is a bare PKCS#10."""
    try:
        encap = signed_data(blob)["encapContentInfo"]
        assert str(encap["eContentType"]) == CMS_DATA_OID
    except Exception:
        return None
    return bytes(encap["eContent"])


def signed_attributes(blob: bytes) -> dict[str, bytes]:
    """The signer's attributes, by type, as the CA reads them."""
    signer = signed_data(blob)["signerInfos"][0]
    return {
        str(attribute["attrType"]): bytes(attribute["attrValues"][0])
        for attribute in signer["signedAttrs"]
    }


def test_the_request_carries_the_pkcs10_as_its_content() -> None:
    certificate, key = agent_pair()
    csr, _ = build_request("target")

    blob = build_on_behalf_of_request(csr, REQUESTER, certificate, key)

    # Re-encoding the PKCS#10 would invalidate its own signature.
    assert inner_request(blob) == csr


def test_the_request_names_the_account_it_is_made_for() -> None:
    certificate, key = agent_pair()
    csr, _ = build_request("target")

    blob = build_on_behalf_of_request(csr, REQUESTER, certificate, key)

    value = signed_attributes(blob)[ENROLLMENT_NAME_VALUE_PAIR_OID]
    pair, _ = der_decode(value, asn1Spec=_NameValuePair())
    # Windows sends both halves null-terminated.
    assert str(pair["name"]) == REQUESTER_NAME + "\0"
    assert str(pair["value"]) == REQUESTER + "\0"


def test_the_digest_attribute_covers_the_pkcs10() -> None:
    certificate, key = agent_pair()
    csr, _ = build_request("target")

    blob = build_on_behalf_of_request(csr, REQUESTER, certificate, key)

    digest, _ = der_decode(signed_attributes(blob)[CMS_MESSAGE_DIGEST_OID])
    assert bytes(digest) == hashlib.sha256(csr).digest()


def test_the_agent_signature_covers_the_attributes() -> None:
    certificate, key = agent_pair()
    csr, _ = build_request("target")

    signer = signed_data(build_on_behalf_of_request(csr, REQUESTER, certificate, key))[
        "signerInfos"
    ][0]

    attributes = rfc5652.SignedAttributes()
    for index, attribute in enumerate(signer["signedAttrs"]):
        attributes.setComponentByPosition(index, attribute)
    # The signature is over the attributes as an explicit SET OF, not over the content.
    load_der_x509_certificate(certificate).public_key().verify(
        bytes(signer["signature"]),
        der_encode(attributes),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def test_a_bare_pkcs10_is_not_mistaken_for_an_agent_request() -> None:
    csr, _ = build_request("target")

    assert inner_request(csr) is None


def test_algorithm_identifiers_carry_the_explicit_null_parameter() -> None:
    certificate, key = agent_pair()
    csr, _ = build_request("target")

    decoded = signed_data(build_on_behalf_of_request(csr, REQUESTER, certificate, key))

    # RFC 4055 requires it for sha256WithRSAEncryption, and a CA rejected the request without it.
    signer = decoded["signerInfos"][0]
    for algorithm in (
        decoded["digestAlgorithms"][0],
        signer["digestAlgorithm"],
        signer["signatureAlgorithm"],
    ):
        assert bytes(algorithm["parameters"]) == b"\x05\x00"
