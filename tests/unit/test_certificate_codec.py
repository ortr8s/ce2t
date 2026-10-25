from __future__ import annotations

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ce2t.codecs.certificate import (
    UPN_OID,
    build_pfx,
    build_request,
    describe,
    issued_application_policies,
    load_pfx,
)
from ce2t.models.constants import APPLICATION_POLICY_EXTENSION_OID, CLIENT_AUTH_OID


def self_sign(csr_der: bytes, *, drop_oids: tuple[str, ...] = ()) -> bytes:
    """Self-sign the request so the codec can be tested without a CA."""
    request = x509.load_der_x509_csr(csr_der)
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(request.subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(request.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
    )
    for extension in request.extensions:
        if extension.oid.dotted_string in drop_oids:
            continue
        builder = builder.add_extension(extension.value, critical=extension.critical)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def test_request_carries_the_requested_upn_in_the_subject_alternative_name() -> None:
    csr_der, _ = build_request("operator", "administrator@example.test")

    request = x509.load_der_x509_csr(csr_der)
    names = request.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.OtherName)

    assert request.subject.rfc4514_string() == "CN=operator"
    assert [name.type_id for name in names] == [UPN_OID]
    # DER UTF8String: tag 0x0c, then the length, then the text.
    assert names[0].value == b"\x0c\x1aadministrator@example.test"


def test_request_without_a_upn_has_no_subject_alternative_name() -> None:
    csr_der, _ = build_request("operator")

    request = x509.load_der_x509_csr(csr_der)
    with pytest.raises(x509.ExtensionNotFound):
        request.extensions.get_extension_for_class(x509.SubjectAlternativeName)


def test_pfx_round_trip_and_description() -> None:
    csr_der, key = build_request("operator", "administrator@example.test")
    certificate = self_sign(csr_der)

    pfx = build_pfx(certificate, key, "secret")
    certificate_pem, key_pem = load_pfx(pfx, "secret")
    subject, not_after, upn = describe(certificate)

    assert certificate_pem.startswith(b"-----BEGIN CERTIFICATE-----")
    assert key_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert subject == "CN=operator"
    assert upn == "administrator@example.test"
    assert not_after > datetime.datetime.now(datetime.UTC)


def test_load_pfx_rejects_a_wrong_passphrase() -> None:
    csr_der, key = build_request("operator")
    pfx = build_pfx(self_sign(csr_der), key, "secret")

    with pytest.raises(ValueError):
        load_pfx(pfx, "wrong")


def test_request_names_the_asked_for_application_policies() -> None:
    csr_der, _ = build_request("operator", application_policies=(CLIENT_AUTH_OID,))

    certificate = self_sign(csr_der)

    assert issued_application_policies(certificate) == (CLIENT_AUTH_OID,)


def test_no_application_policies_are_named_or_read_when_none_are_asked_for() -> None:
    csr_der, _ = build_request("operator")

    assert issued_application_policies(self_sign(csr_der)) == ()


def test_a_dropped_application_policy_extension_reads_as_absent() -> None:
    csr_der, _ = build_request("operator", application_policies=(CLIENT_AUTH_OID,))

    certificate = self_sign(csr_der, drop_oids=(APPLICATION_POLICY_EXTENSION_OID,))

    assert issued_application_policies(certificate) == ()
