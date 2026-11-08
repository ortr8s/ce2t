import pytest
from conftest import DOMAIN_SID, snapshot_factory

from ce2t.analysis.checks.esc17 import INTERCEPTION_PREREQUISITE, ESC17Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import ExploitabilityStatus
from ce2t.models.constants import (
    ANY_PURPOSE_OID,
    CLIENT_AUTH_OID,
    PEND_ALL_REQUESTS,
    SERVER_AUTH_OID,
)


def _snapshot(**factory):
    factory.setdefault("eku_oids", (SERVER_AUTH_OID,))
    return snapshot_factory(**factory)


@pytest.mark.parametrize(
    "eku_oids", [(SERVER_AUTH_OID,), (CLIENT_AUTH_OID, SERVER_AUTH_OID), (ANY_PURPOSE_OID,), ()]
)
def test_enrollee_supplied_subject_server_auth_template_is_reported(eku_oids) -> None:
    findings = ESC17Check().evaluate(_snapshot(eku_oids=eku_oids))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.esc_id == "ESC17"
    assert finding.affected_object == "ESC1"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert {item.attribute_name for item in finding.evidence} >= {
        "msPKI-Certificate-Name-Flag",
        "pKIExtendedKeyUsage / msPKI-Certificate-Application-Policy",
        "nTSecurityDescriptor",
        "certificateTemplates",
    }


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(eku_oids=(CLIENT_AUTH_OID,)),
        _snapshot(name_flags=0),
        _snapshot(published=False),
        _snapshot(descriptor=False),
        _snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _snapshot(signatures=1),
        _snapshot(enrollment_sid=f"{DOMAIN_SID}-512"),
    ],
)
def test_no_finding_without_low_privileged_server_auth_subject_path(snapshot) -> None:
    assert ESC17Check().evaluate(snapshot) == []


def test_enrolling_actor_needs_ca_evidence_and_interception_prerequisite() -> None:
    finding = ESCAnalyzer().run_check("ESC17", _snapshot())[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "have not been verified" in finding.exploitability_reason
    assert finding.exploitability_reason.startswith("operator@example.test has an effective")
    assert finding.exploitability_reason.endswith(INTERCEPTION_PREREQUISITE)


def test_actor_without_enrollment_path_is_not_exploitable() -> None:
    finding = ESCAnalyzer().run_check("ESC17", _snapshot(enrollment_sid="S-1-5-32-545"))[0]

    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE


def test_fingerprint_is_stable_across_scan_revisions() -> None:
    first = ESC17Check().evaluate(_snapshot())[0]
    second = ESC17Check().evaluate(_snapshot(scan_id="scan-0002"))[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id
