from dataclasses import replace

import pytest
from conftest import snapshot_factory

from ce2t.analysis.checks.esc2 import ESC2Check
from ce2t.analysis.esc_analyzer import CheckRegistry, ESCAnalyzer
from ce2t.models import ExploitabilityStatus, ReferenceRole
from ce2t.models.constants import (
    ANY_PURPOSE_OID,
    BUILTIN_USERS_SID,
    CLIENT_AUTH_OID,
    PEND_ALL_REQUESTS,
)


def _esc2_snapshot(*, eku_oids: tuple[str, ...] = (ANY_PURPOSE_OID,), **kwargs):
    snapshot = snapshot_factory(name_flags=0, eku_oids=eku_oids, **kwargs)
    template = replace(
        snapshot.certificate_templates[0],
        name="ESC2",
        display_name="ESC2",
        distinguished_name=snapshot.certificate_templates[
            0
        ].distinguished_name.replace("CN=ESC1,", "CN=ESC2,"),
    )
    authority = replace(
        snapshot.certificate_authorities[0],
        published_template_names=("ESC2",) if snapshot.publications else (),
    )
    return replace(
        snapshot,
        certificate_authorities=(authority,),
        certificate_templates=(template,),
    )


@pytest.mark.parametrize(
    "snapshot",
    [
        _esc2_snapshot(),
        _esc2_snapshot(eku_oids=()),
    ],
    ids=("any-purpose", "no-eku"),
)
def test_any_purpose_and_no_eku_produce_evidence_rich_findings(snapshot) -> None:
    raw_findings = ESC2Check().evaluate(snapshot)
    assert raw_findings[0].exploitability is ExploitabilityStatus.UNKNOWN

    findings = ESCAnalyzer().run_check("ESC2", snapshot)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.esc_id == "ESC2"
    assert finding.affected_object == "ESC2"
    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "have not been verified" in finding.exploitability_reason
    assert "Downstream on-behalf-of targeting" in finding.exploitability_reason
    assert len(finding.evidence) == 5
    assert {evidence.attribute_name for evidence in finding.evidence} == {
        "pKIExtendedKeyUsage / msPKI-Certificate-Application-Policy",
        "msPKI-Enrollment-Flag",
        "msPKI-RA-Signature",
        "nTSecurityDescriptor",
        "certificateTemplates",
    }


def test_any_purpose_application_policy_is_also_detected() -> None:
    snapshot = _esc2_snapshot(eku_oids=())
    template = replace(
        snapshot.certificate_templates[0],
        application_policy_oids=(ANY_PURPOSE_OID,),
    )

    findings = ESC2Check().evaluate(
        replace(snapshot, certificate_templates=(template,))
    )

    assert len(findings) == 1
    assert findings[0].evidence[0].observed_value == f"Any Purpose ({ANY_PURPOSE_OID})"


@pytest.mark.parametrize(
    "snapshot",
    [
        _esc2_snapshot(eku_oids=(CLIENT_AUTH_OID,)),
        _esc2_snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _esc2_snapshot(signatures=1),
        _esc2_snapshot(enrollment_sid="S-1-5-21-999-999-999-1234"),
        _esc2_snapshot(published=False),
        _esc2_snapshot(descriptor=False, complete=False),
    ],
)
def test_secure_or_incomplete_fixture_does_not_confirm_esc2(snapshot) -> None:
    assert ESC2Check().evaluate(snapshot) == []


def test_specific_application_policy_prevents_no_eku_classification() -> None:
    snapshot = _esc2_snapshot(eku_oids=())
    template = replace(
        snapshot.certificate_templates[0],
        application_policy_oids=(CLIENT_AUTH_OID,),
    )

    assert ESC2Check().evaluate(
        replace(snapshot, certificate_templates=(template,))
    ) == []


def test_environment_exposure_is_distinct_from_current_actor() -> None:
    snapshot = _esc2_snapshot(enrollment_sid=BUILTIN_USERS_SID)

    findings = ESCAnalyzer().run_check("ESC2", snapshot)

    assert len(findings) == 1
    assert findings[0].exploitability is ExploitabilityStatus.NOT_EXPLOITABLE


def test_fingerprint_is_stable_across_scan_revisions() -> None:
    first = _esc2_snapshot()
    second = replace(first, scan_id="scan-0002")

    first_finding = ESC2Check().evaluate(first)[0]
    second_finding = ESC2Check().evaluate(second)[0]

    assert first_finding.fingerprint == second_finding.fingerprint
    assert first_finding.id != second_finding.id


def test_default_registry_includes_esc2() -> None:
    assert CheckRegistry().esc_ids == (
        "ESC1", "ESC11", "ESC13", "ESC15", "ESC16", "ESC17", "ESC2", "ESC3", "ESC4", "ESC5",
        "ESC6", "ESC7", "ESC8", "ESC9",
    )


def test_application_policy_precedence_prevents_legacy_any_purpose_false_positive() -> None:
    snapshot = _esc2_snapshot()
    template = replace(
        snapshot.certificate_templates[0],
        application_policy_oids=(CLIENT_AUTH_OID,),
    )

    assert ESC2Check().evaluate(replace(snapshot, certificate_templates=(template,))) == []


def test_finding_references_its_template_and_publishing_ca() -> None:
    finding = ESC2Check().evaluate(_esc2_snapshot())[0]

    assert [(item.role, item.name) for item in finding.related] == [
        (ReferenceRole.TEMPLATE, "ESC2"),
        (ReferenceRole.ISSUING_CA, "TEST-CA"),
    ]
