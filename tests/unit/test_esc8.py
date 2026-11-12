from dataclasses import replace

import pytest
from conftest import DOMAIN_SID, snapshot_factory
from test_ca_policy import ace, descriptor

from ce2t.analysis.checks.esc8 import ESC8Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.enumeration.ca_assessment import WEB_ENROLLMENT_SOURCE, CAAssessmentCollector
from ce2t.models import EndpointProtocol, EnrollmentEndpoint, ExploitabilityStatus
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    MICROSOFT_DEFAULT_POLICY_MODULE,
    PEND_ALL_REQUESTS,
)
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.http_endpoint import EndpointObservation

DOMAIN_COMPUTERS = f"{DOMAIN_SID}-515"
DOMAIN_USERS = f"{DOMAIN_SID}-513"
HTTP_URL = "http://ca01.example.test/certsrv/"
HTTPS_URL = "https://ca01.example.test/certsrv/"
DEFAULT_CA_SECURITY = descriptor(ace(AUTHENTICATED_USERS_SID))


def _endpoint(url=HTTP_URL, **observed):
    protocol = EndpointProtocol.HTTPS if url.startswith("https") else EndpointProtocol.HTTP
    values = {"reachable": True, "ntlm_enabled": True, "extended_protection": None}
    values.update(observed)
    return EnrollmentEndpoint(
        stable_id=f"endpoint-{url}",
        ca_id="ca-guid",
        protocol=protocol,
        url=url,
        source=WEB_ENROLLMENT_SOURCE,
        **values,
    )


def _snapshot(
    *endpoints,
    enrollment_sid=DOMAIN_COMPUTERS,
    security=DEFAULT_CA_SECURITY,
    disposition=1,
    module=MICROSOFT_DEFAULT_POLICY_MODULE,
    collected=True,
    **factory,
):
    snapshot = snapshot_factory(enrollment_sid=enrollment_sid, name_flags=0, **factory)
    authority = snapshot.certificate_authorities[0]
    policy = CAServicePolicy(
        security=security, policy_module=module, request_disposition=disposition
    )
    authority = replace(authority, service_policy=policy if collected else None)
    return replace(
        snapshot,
        certificate_authorities=(authority,),
        enrollment_endpoints=endpoints if endpoints else (_endpoint(),),
    )


def test_http_web_enrollment_with_ntlm_is_exploitable() -> None:
    snapshot = _snapshot()

    raw = ESC8Check().evaluate(snapshot)
    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert raw[0].exploitability is ExploitabilityStatus.UNKNOWN
    assert finding.title == "ESC8: NTLM relay to HTTP enrollment endpoint"
    assert (finding.severity, finding.confidence) == ("high", "high")
    assert finding.affected_object == "TEST-CA"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "ESC1 (domain computers)" in finding.exploitability_reason
    assert "no account was induced to authenticate" in finding.exploitability_reason
    assert finding.evidence[0].observed_value == (
        f"{HTTP_URL}: reachable=yes, NTLM=yes, EPA required=n/a (HTTP)"
    )
    assert finding.evidence[-1].observed_value == "ESC1 (domain computers)"


def test_https_without_required_epa_is_exploitable() -> None:
    snapshot = _snapshot(_endpoint(HTTPS_URL, extended_protection=False))

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "EPA required=no" in finding.evidence[0].observed_value


def test_domain_controller_victim_is_named() -> None:
    snapshot = _snapshot(enrollment_sid="S-1-5-9")

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert "ESC1 (domain controllers)" in finding.exploitability_reason


@pytest.mark.parametrize(
    ("security", "expected"),
    [
        (descriptor(ace(DOMAIN_USERS)), ExploitabilityStatus.EXPLOITABLE),
        (None, ExploitabilityStatus.UNKNOWN),
        (descriptor(ace(DOMAIN_USERS, allow=False)), ExploitabilityStatus.NOT_EXPLOITABLE),
        (descriptor(ace(DOMAIN_COMPUTERS)), ExploitabilityStatus.NOT_EXPLOITABLE),
    ],
)
def test_user_relay_path_requires_matching_ca_permissions(security, expected) -> None:
    snapshot = _snapshot(enrollment_sid=DOMAIN_USERS, security=security)

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.exploitability is expected
    if expected is ExploitabilityStatus.EXPLOITABLE:
        assert "ESC1 (domain users)" in finding.exploitability_reason
        assert finding.evidence[-1].observed_value == "ESC1 (domain users)"


def test_https_with_unknown_epa_is_reported_unconfirmed() -> None:
    snapshot = _snapshot(_endpoint(HTTPS_URL))

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.title.startswith("ESC8 (unconfirmed)")
    assert finding.confidence == "low"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert HTTPS_URL in finding.exploitability_reason


def test_safe_endpoints_are_listed_beside_the_relayable_one() -> None:
    snapshot = _snapshot(_endpoint(), _endpoint(HTTPS_URL, extended_protection=True))

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert HTTPS_URL not in finding.exploitability_reason
    assert "EPA required=yes" in finding.evidence[1].observed_value


@pytest.mark.parametrize(
    "endpoint",
    [
        _endpoint(HTTPS_URL, extended_protection=True),
        _endpoint(ntlm_enabled=False),
        _endpoint(reachable=False),
        _endpoint(ntlm_enabled=None),
        _endpoint(reachable=None),
        replace(_endpoint(), renewal_only=True),
        replace(_endpoint(), ca_id="other-ca"),
        replace(_endpoint(), protocol=EndpointProtocol.RPC),
    ],
)
def test_no_ntlm_accepting_enrollment_endpoint_produces_no_finding(endpoint) -> None:
    assert ESC8Check().evaluate(_snapshot(endpoint)) == []


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(enrollment_sid=f"{DOMAIN_SID}-9999"),
        _snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _snapshot(signatures=1),
        _snapshot(eku_oids=("1.3.6.1.5.5.7.3.1",)),
        _snapshot(published=False),
        _snapshot(security=descriptor(ace(DOMAIN_COMPUTERS, allow=False))),
    ],
)
def test_relay_without_victim_template_is_a_precondition(snapshot) -> None:
    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.title.startswith("ESC8 (precondition)")
    assert finding.severity == "medium"
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert finding.evidence[-1].observed_value == "<none>"


def test_incomplete_evidence_is_unknown_not_safe() -> None:
    snapshot = _snapshot(enrollment_sid=f"{DOMAIN_SID}-513", complete=False)

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "incomplete" in finding.exploitability_reason


def _with_unresolved_template(snapshot, missing):
    template = snapshot.certificate_templates[0]
    security = (
        None if missing else replace(template.security_descriptor, access_evidence_complete=False)
    )
    return replace(
        snapshot, certificate_templates=(replace(template, security_descriptor=security),)
    )


@pytest.mark.parametrize("missing", [True, False])
def test_unresolved_template_acl_is_unknown_even_when_snapshot_is_complete(missing) -> None:
    snapshot = _with_unresolved_template(_snapshot(enrollment_sid=DOMAIN_USERS), missing)

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert snapshot.complete
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "ACL evidence is missing or incomplete" in finding.exploitability_reason
    assert "ESC1" in finding.exploitability_reason
    assert "template ACLs unknown" in finding.title
    assert finding.confidence == "low"
    assert finding.evidence[-1].attribute_name == "nTSecurityDescriptor (relay victim templates)"


@pytest.mark.parametrize("missing", [True, False])
@pytest.mark.parametrize(
    "options",
    [
        {"disposition": 0x101},
        {"security": descriptor(ace(AUTHENTICATED_USERS_SID, allow=False))},
        {"published": False},
        {"enrollment_flags": PEND_ALL_REQUESTS},
        {"signatures": 1},
        {"eku_oids": ("1.3.6.1.5.5.7.3.1",)},
    ],
)
def test_known_block_still_blocks_path_with_unresolved_template_acl(missing, options) -> None:
    snapshot = _with_unresolved_template(_snapshot(**options), missing)

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE


@pytest.mark.parametrize("permitted", [True, False])
def test_alternative_template_paths_preserve_unknown_or_confirmed_access(permitted) -> None:
    snapshot = _with_unresolved_template(_snapshot(), True)
    alternative = _snapshot(enrollment_sid=DOMAIN_USERS if permitted else f"{DOMAIN_SID}-9999")
    template = replace(
        alternative.certificate_templates[0],
        stable_id="alternative", name="Alternative", distinguished_name="CN=Alternative",
    )
    publication = replace(snapshot.publications[0], template_id=template.stable_id)
    snapshot = replace(
        snapshot,
        certificate_templates=snapshot.certificate_templates + (template,),
        publications=snapshot.publications + (publication,),
    )

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    expected = ExploitabilityStatus.EXPLOITABLE if permitted else ExploitabilityStatus.UNKNOWN
    assert finding.exploitability is expected
    if permitted:
        assert "Alternative (domain users)" in finding.exploitability_reason
    else:
        assert "ACL evidence is missing or incomplete" in finding.exploitability_reason


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"collected": False}, "issuance policy"),
        ({"security": None}, "CA enrollment rights"),
        ({"security": b""}, "CA enrollment rights"),
        ({"security": descriptor(ace("S-1-5-32-555"))}, "CA enrollment rights"),
        ({"disposition": None}, "request disposition"),
        ({"module": "Custom.Policy"}, "unsupported"),
        ({"module": "Custom.Policy", "disposition": 0x101}, "unsupported"),
        ({"module": ""}, "issuance policy"),
    ],
)
def test_unresolved_ca_evidence_does_not_establish_exploitability(options, reason) -> None:
    finding = ESCAnalyzer().run_check("ESC8", _snapshot(**options))[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert reason in finding.exploitability_reason


@pytest.mark.parametrize("disposition", [0, 2, 3, 0x101])
@pytest.mark.parametrize("security", [None, descriptor(ace(AUTHENTICATED_USERS_SID))])
@pytest.mark.parametrize("endpoint", [_endpoint(), _endpoint(HTTPS_URL)])
def test_ca_issuance_block_overrides_unknown_acl_or_epa(disposition, security, endpoint) -> None:
    snapshot = _snapshot(endpoint, disposition=disposition, security=security)

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    # Pending approval is a confirmed block; any other disposition is merely unconfirmed.
    assert finding.exploitability is (
        ExploitabilityStatus.NOT_EXPLOITABLE
        if disposition == 0x101
        else ExploitabilityStatus.UNKNOWN
    )
    assert ("pending/manual approval" if disposition == 0x101 else "automatic issuance") in (
        finding.exploitability_reason
    )


def test_ca_permission_for_different_victim_does_not_complete_template_path() -> None:
    # Computers can enroll in the template, but only DCs have confirmed CA rights.
    security = descriptor(ace("S-1-5-9"), ace("S-1-5-32-555"))

    finding = ESCAnalyzer().run_check("ESC8", _snapshot(security=security))[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "CA enrollment rights" in finding.exploitability_reason


def test_confirmed_victim_path_is_not_hidden_by_unknown_alternative() -> None:
    security = descriptor(ace(DOMAIN_COMPUTERS), ace("S-1-5-32-555"))
    snapshot = _snapshot(enrollment_sid=AUTHENTICATED_USERS_SID, security=security)

    finding = ESCAnalyzer().run_check("ESC8", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "ESC1 (domain computers)" in finding.exploitability_reason
    assert "domain controllers" not in finding.exploitability_reason
    assert "permits automatic issuance" in finding.exploitability_reason


class Prober:
    def __init__(self, observations):
        self.observations = observations
        self.calls = []

    def observe(self, url, domain, credentials, *, address=""):
        self.calls.append((url, address))
        return self.observations.get(url, EndpointObservation(errors=("HTTP probe timed out",)))


def test_collector_probes_published_and_web_enrollment_urls() -> None:
    ces = replace(
        _endpoint("https://ces.example.test/CES", reachable=None, ntlm_enabled=None),
        source="msPKI-Enrollment-Servers",
    )
    snapshot = replace(snapshot_factory(), enrollment_endpoints=(ces,))
    prober = Prober(
        {
            HTTP_URL: EndpointObservation(present=True, reachable=True, ntlm_enabled=True),
            HTTPS_URL: EndpointObservation(present=False, reachable=True, ntlm_enabled=False),
            ces.url: EndpointObservation(present=False, reachable=True, ntlm_enabled=False),
        }
    )
    progress = []

    result = CAAssessmentCollector(prober=prober)._probe_endpoints(
        snapshot,
        "example.test",
        CredentialMaterial("operator", "secret"),
        {"ca01.example.test": "192.0.2.50"},
        progress.append,
    )

    # The CA_IP override applies only to the CA host; a 404 CES URL is still recorded.
    assert sorted(prober.calls) == [
        (HTTP_URL, "192.0.2.50"),
        (HTTPS_URL, "192.0.2.50"),
        (ces.url, ""),
    ]
    by_url = {endpoint.url: endpoint for endpoint in result.enrollment_endpoints}
    assert set(by_url) == {HTTP_URL, ces.url}
    assert by_url[HTTP_URL].ntlm_enabled is True
    assert by_url[HTTP_URL].source == WEB_ENROLLMENT_SOURCE
    assert by_url[ces.url].ntlm_enabled is False


def test_collector_keeps_unanswered_web_enrollment_as_unknown() -> None:
    progress = []

    result = CAAssessmentCollector(prober=Prober({}))._probe_endpoints(
        snapshot_factory(),
        "example.test",
        CredentialMaterial("operator", "s"),
        {},
        progress.append,
    )

    assert {endpoint.url for endpoint in result.enrollment_endpoints} == {HTTP_URL, HTTPS_URL}
    assert all(endpoint.ntlm_enabled is None for endpoint in result.enrollment_endpoints)
    assert f"Enrollment endpoint {HTTP_URL}: HTTP probe timed out" in progress
    assert ESC8Check().evaluate(result) == []
