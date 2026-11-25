import pytest
from conftest import snapshot_factory

from ce2t.analysis.checks.esc9 import ESC9Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import ExploitabilityStatus, ReferenceRole
from ce2t.models.constants import BUILTIN_USERS_SID, NO_SECURITY_EXTENSION, PEND_ALL_REQUESTS


def _snapshot(*, enrollment_flags=NO_SECURITY_EXTENSION, **factory):
    return snapshot_factory(name_flags=0, enrollment_flags=enrollment_flags, **factory)


@pytest.mark.parametrize("eku_oids", [("1.3.6.1.5.5.7.3.2",), ()])
def test_template_without_sid_extension_is_reported(eku_oids) -> None:
    findings = ESCAnalyzer().run_check("ESC9", _snapshot(eku_oids=eku_oids))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.affected_object == "ESC1"
    assert finding.evidence[0].attribute_name == "msPKI-Enrollment-Flag"
    assert finding.evidence[0].observed_value == "0x00080000"


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(enrollment_flags=0),
        _snapshot(published=False),
        _snapshot(descriptor=False),
        _snapshot(enrollment_flags=NO_SECURITY_EXTENSION | PEND_ALL_REQUESTS),
        _snapshot(signatures=1),
        _snapshot(eku_oids=("1.3.6.1.5.5.7.3.1",)),
        _snapshot(enrollment_sid="S-1-5-21-111-222-333-512"),
    ],
)
def test_no_finding_without_low_privileged_authentication_path(snapshot) -> None:
    assert ESC9Check().evaluate(snapshot) == []


@pytest.mark.parametrize(
    "snapshot",
    [_snapshot(), _snapshot(enrollment_sid=BUILTIN_USERS_SID), _snapshot(complete=False)],
)
def test_exploitability_is_always_unknown_because_dc_binding_is_not_read(snapshot) -> None:
    finding = ESCAnalyzer().run_check("ESC9", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "StrongCertificateBindingEnforcement" in finding.exploitability_reason
    assert "only way to verify this vulnerability exists is to exploit it" in (
        finding.exploitability_reason
    )
    assert "only way to verify" not in finding.description


def test_fingerprint_is_stable_across_scan_revisions() -> None:
    first = ESC9Check().evaluate(_snapshot())[0]
    second = ESC9Check().evaluate(_snapshot(scan_id="scan-0002"))[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id


def test_finding_references_its_template_and_publishing_ca() -> None:
    finding = ESC9Check().evaluate(_snapshot())[0]

    assert [(item.role, item.name) for item in finding.related] == [
        (ReferenceRole.TEMPLATE, "ESC1"),
        (ReferenceRole.ISSUING_CA, "TEST-CA"),
    ]
