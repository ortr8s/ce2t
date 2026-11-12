from dataclasses import replace

import pytest
from conftest import DOMAIN_SID, snapshot_factory
from test_enrollment_verification import PERMIT

from ce2t.analysis.checks.esc15 import UNVERIFIED_PATCH_REASON, ESC15Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import ExploitabilityStatus, ReferenceRole, TemplatePublication
from ce2t.models.constants import PEND_ALL_REQUESTS

SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"


def _snapshot(*, schema_version=1, **factory):
    factory.setdefault("eku_oids", (SERVER_AUTH_OID,))
    snapshot = snapshot_factory(**factory)
    template = replace(snapshot.certificate_templates[0], schema_version=schema_version)
    return replace(snapshot, certificate_templates=(template,))


@pytest.mark.parametrize("eku_oids", [(SERVER_AUTH_OID,), ("1.3.6.1.5.5.7.3.2",), ()])
def test_v1_enrollee_supplied_subject_template_is_reported(eku_oids) -> None:
    findings = ESC15Check().evaluate(_snapshot(eku_oids=eku_oids))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.esc_id == "ESC15"
    assert finding.affected_object == "ESC1"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert finding.evidence[0].attribute_name == "msPKI-Template-Schema-Version"
    assert finding.evidence[0].observed_value == "1"
    assert UNVERIFIED_PATCH_REASON in finding.description


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(schema_version=2),
        _snapshot(name_flags=0),
        _snapshot(published=False),
        _snapshot(descriptor=False),
        _snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _snapshot(signatures=1),
        _snapshot(enrollment_sid=f"{DOMAIN_SID}-512"),
    ],
)
def test_no_finding_without_low_privileged_v1_subject_path(snapshot) -> None:
    assert ESC15Check().evaluate(snapshot) == []


def test_enrolling_actor_stays_unknown_until_ca_patch_level_is_known() -> None:
    snapshot = _snapshot()
    snapshot = replace(snapshot, certificate_authorities=(
        replace(snapshot.certificate_authorities[0], service_policy=PERMIT),
    ))
    finding = ESCAnalyzer().run_check("ESC15", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert finding.exploitability_reason.startswith("operator@example.test has an effective")
    assert finding.exploitability_reason.endswith(UNVERIFIED_PATCH_REASON)


def test_actor_without_enrollment_path_is_not_exploitable() -> None:
    finding = ESCAnalyzer().run_check("ESC15", _snapshot(enrollment_sid="S-1-5-32-545"))[0]

    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE


def test_fingerprint_is_stable_across_scan_revisions() -> None:
    first = ESC15Check().evaluate(_snapshot())[0]
    second = ESC15Check().evaluate(_snapshot(scan_id="scan-0002"))[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id


def test_v1_finding_carries_one_path_per_publishing_ca() -> None:
    snapshot = _snapshot()
    first = snapshot.certificate_authorities[0]
    second = replace(first, stable_id="ca-2", name="SECOND-CA", dns_host_name="ca02.example.test")
    template = snapshot.certificate_templates[0]
    snapshot = replace(
        snapshot,
        certificate_authorities=(first, second),
        publications=(
            TemplatePublication(ca_id=first.stable_id, template_id=template.stable_id),
            TemplatePublication(ca_id=second.stable_id, template_id=template.stable_id),
        ),
    )

    finding = ESC15Check().evaluate(snapshot)[0]

    assert [path.first(ReferenceRole.ISSUING_CA).name for path in finding.related] == [
        "SECOND-CA",
        "TEST-CA",
    ]
    assert finding.related[0].first(ReferenceRole.TEMPLATE).name == "ESC1"
