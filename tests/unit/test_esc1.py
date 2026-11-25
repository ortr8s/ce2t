from dataclasses import replace

import pytest
from conftest import snapshot_factory

from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import ExploitabilityStatus
from ce2t.models.constants import BUILTIN_USERS_SID, CLIENT_AUTH_OID, PEND_ALL_REQUESTS


def test_vulnerable_fixture_produces_one_evidence_rich_finding(vulnerable_snapshot) -> None:
    raw_findings = ESC1Check().evaluate(vulnerable_snapshot)
    assert raw_findings[0].exploitability is ExploitabilityStatus.UNKNOWN
    findings = ESCAnalyzer().analyze(vulnerable_snapshot)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.esc_id == "ESC1"
    assert finding.affected_object == "ESC1"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "have not been verified" in finding.exploitability_reason
    assert len(finding.evidence) == 6
    assert {item.attribute_name for item in finding.evidence} >= {
        "msPKI-Certificate-Name-Flag",
        "nTSecurityDescriptor",
        "certificateTemplates",
    }


@pytest.mark.parametrize(
    "snapshot",
    [
        snapshot_factory(name_flags=0),
        snapshot_factory(enrollment_flags=PEND_ALL_REQUESTS),
        snapshot_factory(signatures=1),
        snapshot_factory(enrollment_sid="S-1-5-21-999-999-999-1234"),
        snapshot_factory(published=False),
        snapshot_factory(descriptor=False, complete=False),
    ],
)
def test_secure_or_incomplete_fixture_does_not_confirm_esc1(snapshot) -> None:
    assert ESC1Check().evaluate(snapshot) == []


def test_template_without_an_eku_authenticates_and_is_esc1() -> None:
    finding = ESC1Check().evaluate(snapshot_factory(eku_oids=()))[0]

    policies = next(
        item for item in finding.evidence if "pKIExtendedKeyUsage" in item.attribute_name
    )
    assert policies.observed_value == "<none>"


def test_environment_exposure_is_distinct_from_current_actor() -> None:
    snapshot = snapshot_factory(enrollment_sid=BUILTIN_USERS_SID)
    findings = ESCAnalyzer().analyze(snapshot)
    assert len(findings) == 1
    assert findings[0].exploitability is ExploitabilityStatus.NOT_EXPLOITABLE


def test_fingerprint_is_stable_across_scan_revisions(vulnerable_snapshot) -> None:
    second = replace(vulnerable_snapshot, scan_id="scan-0002")
    first_finding = ESC1Check().evaluate(vulnerable_snapshot)[0]
    second_finding = ESC1Check().evaluate(second)[0]
    assert first_finding.fingerprint == second_finding.fingerprint
    assert first_finding.id != second_finding.id


def test_application_policy_precedence_prevents_legacy_client_auth_false_positive() -> None:
    snapshot = snapshot_factory(eku_oids=(CLIENT_AUTH_OID,))
    template = replace(
        snapshot.certificate_templates[0],
        application_policy_oids=("1.3.6.1.5.5.7.3.1",),
    )

    assert ESC1Check().evaluate(replace(snapshot, certificate_templates=(template,))) == []


def test_inherit_only_enrollment_does_not_create_false_positive(vulnerable_snapshot):
    template = vulnerable_snapshot.certificate_templates[0]
    descriptor = template.security_descriptor
    descriptor = replace(
        descriptor, dacl=tuple(replace(ace, inherit_only=True) for ace in descriptor.dacl)
    )
    snapshot = replace(
        vulnerable_snapshot,
        certificate_templates=(
            replace(
                template,
                security_descriptor=descriptor,
            ),
        ),
    )
    assert ESC1Check().evaluate(snapshot) == []


def test_affected_component_is_the_name_modules_accept(vulnerable_snapshot) -> None:
    """The display name is for people; TEMPLATE takes the template's name (its CN)."""
    template = replace(
        vulnerable_snapshot.certificate_templates[0], name="WebServer", display_name="Web Server"
    )
    snapshot = replace(vulnerable_snapshot, certificate_templates=(template,))
    finding = ESC1Check().evaluate(snapshot)[0]
    assert finding.affected_object == "WebServer"
