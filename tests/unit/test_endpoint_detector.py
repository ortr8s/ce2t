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
            "120https://ca01.example.test/CES_Kerberos/service.svc/CES",
            "241http://ca01.example.test/CES_UsernamePassword/service.svc/CES",
            "380https://ca01.example.test/CES_ClientCertificate/service.svc/CES",
            "190https://ca01.example.test/CES_Unknown/service.svc/CES",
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
