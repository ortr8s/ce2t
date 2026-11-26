from __future__ import annotations

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ce2t.codecs.certificate import (
    UPN_OID,
    CertificateMapping,
    InvalidSidError,
    build_pfx,
    build_request,
    describe,
    describe_mapping,
    issued_application_policies,
    load_pfx,
    sid_san_uri,
    validate_sid,
)
from ce2t.models.constants import (
    APPLICATION_POLICY_EXTENSION_OID,
    CLIENT_AUTH_OID,
    SZOID_NTDS_CA_SECURITY_EXT,
)


def self_sign(csr_der: bytes, *, drop_oids: tuple[str, ...] = (), upn: str = "") -> bytes:
    """Self-sign the request so the codec can be tested without a CA.

    upn replaces the request's subject alternative name, as a template that builds the SAN
    from the directory does to a supplied one.
    """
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
        if upn and isinstance(extension.value, x509.SubjectAlternativeName):
            continue
        builder = builder.add_extension(extension.value, critical=extension.critical)
    if upn:
        # A DER UTF8String: tag, single-byte length, then the text.
        value = b"\x0c" + bytes([len(upn)]) + upn.encode()
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.OtherName(UPN_OID, value)]), critical=False
        )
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


# SID in SAN URI and the security extension (ESC1/ESC6 + ESC9/ESC16 path) ----------------

VICTIM_SID = "S-1-5-21-1151514997-1173878538-915083476-1105"
OTHER_SID = "S-1-5-21-1151514997-1173878538-915083476-1106"


def _tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    length = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


def security_extension_der(sid: str) -> bytes:
    """The szOID_NTDS_CA_SECURITY_EXT content: GeneralNames -> otherName -> OCTET STRING SID."""
    oid = _tlv(0x06, bytes([0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02, 0x01]))
    explicit = _tlv(0xA0, _tlv(0x04, sid.encode()))
    other_name = _tlv(0xA0, oid + explicit)  # [0] IMPLICIT AnotherName
    return _tlv(0x30, other_name)


def cert_with(
    *,
    upn: str = "",
    san_sid: str = "",
    extension_sid: str = "",
    extension_der: bytes | None = None,
) -> bytes:
    """A self-signed certificate carrying the chosen UPN, SAN URI SID and extension SID."""
    sid_uri = sid_san_uri(san_sid) if san_sid else ""
    csr = x509.load_der_x509_csr(build_request("operator", upn, sid_uri=sid_uri)[0])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
    )
    for extension in csr.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    if extension_sid or extension_der is not None:
        content = (
            security_extension_der(extension_sid) if extension_sid else extension_der or b""
        )
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(SZOID_NTDS_CA_SECURITY_EXT), content
            ),
            critical=False,
        )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize(
    "sid",
    [
        VICTIM_SID,
        "S-1-5-18",
        "S-1-5-32-544",
        "s-1-5-21-1-2-3-1000",  # case-insensitive prefix
    ],
)
def test_validate_sid_accepts_well_formed_sids(sid: str) -> None:
    assert validate_sid(sid) == sid


@pytest.mark.parametrize(
    "sid",
    [
        "",
        "S-1-5",  # no sub-authority
        "1-5-21-1-2-3",  # no S-
        "S-2-5-21-1-2-3",  # wrong revision
        "S-1-5-21-1-2-x",  # non-numeric
        "S-1-5-" + str(2**32),  # sub-authority wider than 32 bits
        "S-1-" + str(2**48) + "-1",  # authority wider than 48 bits
        "S-1-5-" + "-".join("1" for _ in range(16)),  # more than 15 sub-authorities
        "S-1-5-21-\u0661\u0662",  # Arabic-Indic digits: not a SID a KDC would read
    ],
)
def test_validate_sid_rejects_malformed_sids(sid: str) -> None:
    with pytest.raises(InvalidSidError):
        validate_sid(sid)


def test_sid_san_uri_uses_the_kdc_literal_form() -> None:
    assert sid_san_uri(VICTIM_SID) == f"tag:microsoft.com,2022-09-14:sid:{VICTIM_SID}"


def test_build_request_carries_both_the_upn_and_the_sid_san_uri() -> None:
    csr_der, _ = build_request(
        "operator", "victim@example.test", sid_uri=sid_san_uri(VICTIM_SID)
    )

    request = x509.load_der_x509_csr(csr_der)
    san = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    # The UPN is the Windows otherName; the SID is a uniformResourceIdentifier, not an "URL=".
    assert [name.type_id for name in san.get_values_for_type(x509.OtherName)] == [UPN_OID]
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == [
        f"tag:microsoft.com,2022-09-14:sid:{VICTIM_SID}"
    ]


def test_build_request_without_a_sid_adds_no_uri() -> None:
    csr_der, _ = build_request("operator", "victim@example.test")

    request = x509.load_der_x509_csr(csr_der)
    san = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == []


def test_describe_mapping_reads_upn_san_uri_and_security_extension() -> None:
    mapping = describe_mapping(
        cert_with(upn="victim@example.test", san_sid=VICTIM_SID, extension_sid=VICTIM_SID)
    )

    assert mapping.upn == "victim@example.test"
    assert mapping.san_uri_sid == VICTIM_SID
    assert mapping.security_extension_sid == VICTIM_SID


def test_describe_mapping_reports_an_absent_security_extension() -> None:
    mapping = describe_mapping(cert_with(upn="victim@example.test", san_sid=VICTIM_SID))

    assert mapping.san_uri_sid == VICTIM_SID
    assert mapping.security_extension_sid == ""


def test_describe_mapping_reads_a_conflicting_security_extension_sid() -> None:
    mapping = describe_mapping(cert_with(san_sid=VICTIM_SID, extension_sid=OTHER_SID))

    assert mapping.san_uri_sid == VICTIM_SID
    assert mapping.security_extension_sid == OTHER_SID


@pytest.mark.parametrize(
    "content",
    [
        b"\x30\x06\x06\x01",  # GeneralNames whose length exceeds the content
        b"\x05\x00",  # NULL where GeneralNames is expected
        security_extension_der(VICTIM_SID)[:-2],  # truncated inside the SID octets
    ],
)
def test_describe_mapping_reports_an_unreadable_security_extension(content: bytes) -> None:
    """A malformed extension is reported as unreadable, not as the extension being absent."""
    mapping = describe_mapping(cert_with(san_sid=VICTIM_SID, extension_der=content))

    assert mapping.security_extension_sid == ""
    assert mapping.security_extension_unreadable is True
    assert mapping.san_uri_sid == VICTIM_SID


def test_describe_mapping_without_the_security_extension_is_not_unreadable() -> None:
    mapping = describe_mapping(cert_with(upn="victim@example.test", san_sid=VICTIM_SID))

    assert mapping.security_extension_sid == ""
    assert mapping.security_extension_unreadable is False


def test_describe_mapping_reads_a_well_formed_extension_as_readable() -> None:
    mapping = describe_mapping(cert_with(extension_sid=VICTIM_SID))

    assert mapping.security_extension_sid == VICTIM_SID
    assert mapping.security_extension_unreadable is False


def test_a_malformed_application_policy_extension_is_a_value_error() -> None:
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "operator")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=5))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(APPLICATION_POLICY_EXTENSION_OID), b"\x04\x02hi"
            ),
            critical=False,
        )
    )
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    certificate = builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    with pytest.raises(ValueError, match="application policies"):
        issued_application_policies(certificate)


@pytest.mark.parametrize(
    ("subject", "upn", "expected"),
    [
        ("CN=operator", "victim@example.test", "CN=operator (UPN victim@example.test)"),
        ("CN=operator", "", "CN=operator"),
        # A template that builds the SAN from the directory and sets no subject name flag
        # issues an empty subject, so the UPN is the only identity to name.
        ("", "victim@example.test", "UPN victim@example.test"),
        ("", "", "no named identity (empty subject, no UPN)"),
    ],
)
def test_identity_label_names_what_the_certificate_carries(subject, upn, expected) -> None:
    mapping = CertificateMapping(
        subject=subject,
        not_after=datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC),
        upn=upn,
        san_uri_sid="",
        security_extension_sid="",
    )

    assert mapping.identity_label == expected
