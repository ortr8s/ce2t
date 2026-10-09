import pytest

from ce2t.enumeration.endpoint_detector import EnrollmentEndpointDetector
from ce2t.models import CertificateAuthority, EndpointAuthType, EndpointProtocol


def test_directory_endpoint_metadata_is_normalized_without_network_claims() -> None:
    authority = CertificateAuthority(
        stable_id="ca-id",
        name="TEST-CA",
        dns_host_name="ca01.example.test",
        distinguished_name="CN=TEST-CA",
        published_template_names=(),
        enrollment_server_values=(
            "1\n2\n0\nhttps://ca01.example.test/CES_Kerberos/service.svc/CES\n0",
            "2\n4\n1\nhttp://ca01.example.test/CES_UsernamePassword/service.svc/CES\n0",
            "3\n8\n0\nhttps://ca01.example.test/CES_ClientCertificate/service.svc/CES\n0",
            "1\n9\n0\nhttps://ca01.example.test/CES_Unknown/service.svc/CES\n0",
            "not endpoint metadata",
        ),
    )

    endpoints, errors = EnrollmentEndpointDetector().detect((authority,))
    by_auth = {endpoint.authentication: endpoint for endpoint in endpoints}

    assert len(endpoints) == 4
    assert by_auth[EndpointAuthType.KERBEROS].priority == 1
    assert by_auth[EndpointAuthType.KERBEROS].protocol is EndpointProtocol.HTTPS
    assert not by_auth[EndpointAuthType.KERBEROS].renewal_only
    assert by_auth[EndpointAuthType.KERBEROS].reachable is None
    assert by_auth[EndpointAuthType.KERBEROS].ntlm_enabled is None
    assert by_auth[EndpointAuthType.KERBEROS].extended_protection is None
    assert by_auth[EndpointAuthType.USERNAME_PASSWORD].protocol is EndpointProtocol.HTTP
    assert by_auth[EndpointAuthType.USERNAME_PASSWORD].renewal_only
    assert by_auth[EndpointAuthType.CLIENT_CERTIFICATE].priority == 3
    assert by_auth[EndpointAuthType.UNKNOWN].priority == 1
    assert len({endpoint.stable_id for endpoint in endpoints}) == 4
    assert errors == ("Enrollment endpoint metadata could not be normalized for TEST-CA",)


def test_directory_published_newline_fields_are_normalized() -> None:
    """msPKI-Enrollment-Servers publishes priority, auth, renewal and URI on separate lines."""
    authority = CertificateAuthority(
        stable_id="ca-id",
        name="lab-LAB-DC-CA",
        dns_host_name="LAB-DC.lab.local",
        distinguished_name="CN=lab-LAB-DC-CA",
        published_template_names=(),
        enrollment_server_values=(
            "1\n2\n0\nhttps://lab-dc.lab.local/lab-LAB-DC-CA_CES_Kerberos/service.svc/CES\n0",
        ),
    )

    endpoints, errors = EnrollmentEndpointDetector().detect((authority,))

    assert errors == ()
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint.priority == 1
    assert endpoint.authentication is EndpointAuthType.KERBEROS
    assert endpoint.protocol is EndpointProtocol.HTTPS
    assert not endpoint.renewal_only
    assert endpoint.url == (
        "https://lab-dc.lab.local/lab-LAB-DC-CA_CES_Kerberos/service.svc/CES"
    )


@pytest.mark.parametrize(
    "value",
    [
        "1\n2\n0",  # URI field absent
        "1\n2\nhttps://ca01.example.test/CES",  # renewal flag absent
        "1\n2\n0\nftp://ca01.example.test/CES\n0",  # non-HTTP scheme
        "1\n2\n0\nhttps://ca01.example.test/a b\n0",  # whitespace inside the URI
        "x\n2\n0\nhttps://ca01.example.test/CES\n0",  # non-numeric priority
        "\u0661\n2\n0\nhttps://ca01.example.test/CES\n0",  # non-ASCII digit
        "",
    ],
)
def test_malformed_values_are_reported_not_guessed(value) -> None:
    authority = CertificateAuthority(
        stable_id="ca-id",
        name="TEST-CA",
        dns_host_name="ca01.example.test",
        distinguished_name="CN=TEST-CA",
        published_template_names=(),
        enrollment_server_values=(value,),
    )

    endpoints, errors = EnrollmentEndpointDetector().detect((authority,))

    assert endpoints == ()
    assert errors == ("Enrollment endpoint metadata could not be normalized for TEST-CA",)


def test_trailing_fields_and_crlf_do_not_block_normalization() -> None:
    authority = CertificateAuthority(
        stable_id="ca-id",
        name="TEST-CA",
        dns_host_name="ca01.example.test",
        distinguished_name="CN=TEST-CA",
        published_template_names=(),
        enrollment_server_values=(
            "1\r\n2\r\n0\r\nhttps://ca01.example.test/CES\r\n0\r\n9",
        ),
    )

    endpoints, errors = EnrollmentEndpointDetector().detect((authority,))

    assert errors == ()
    assert endpoints[0].url == "https://ca01.example.test/CES"
    assert endpoints[0].authentication is EndpointAuthType.KERBEROS
