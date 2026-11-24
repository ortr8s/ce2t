from dataclasses import replace

import pytest
from conftest import snapshot_factory
from test_ca_policy import ace, descriptor

from ce2t.analysis.checks.esc6 import ESC6Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import ExploitabilityStatus
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import (
    BUILTIN_USERS_SID,
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    NO_SECURITY_EXTENSION,
    PEND_ALL_REQUESTS,
)

MODULE = "CertificateAuthority_MicrosoftDefault.Policy"
DEFAULT_EDIT_FLAGS = 0x0011014E


def _snapshot(
    *,
    edit_flags=DEFAULT_EDIT_FLAGS | EDITF_ATTRIBUTESUBJECTALTNAME2,
    security=None,
    disposition=1,
    module=MODULE,
    collected=True,
    **factory,
):
    snapshot = snapshot_factory(name_flags=0, **factory)
    policy = CAServicePolicy(
        security=descriptor(ace()) if security is None else security,
        policy_module=module,
        request_disposition=disposition,
        edit_flags=edit_flags,
        field_sources=(("edit_flags", "MS-CSRA"),),
    )
    authority = replace(
        snapshot.certificate_authorities[0], service_policy=policy if collected else None
    )
    return replace(snapshot, certificate_authorities=(authority,))


def test_flag_with_enrollable_authentication_template_is_exploitable() -> None:
    """ESC6 needs only the CA flag plus an enrollment path; no template flag is required."""
    snapshot = _snapshot()

    raw = ESC6Check().evaluate(snapshot)
    findings = ESCAnalyzer().run_check("ESC6", snapshot)

    assert raw[0].exploitability is ExploitabilityStatus.UNKNOWN
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    assert not finding.title.startswith("ESC6 (precondition)")
    assert finding.affected_object == "TEST-CA"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    # The SID extension is a caveat on the mapping, not a precondition of the finding.
    assert "SID security extension" in finding.exploitability_reason
    assert "ESC10" in finding.exploitability_reason
    edit_flags = finding.evidence[0]
    assert edit_flags.attribute_name == f"PolicyModules\\{MODULE}\\EditFlags"
    assert edit_flags.observed_value == "0x0015014e\nsource=MS-CSRA"


def test_template_without_sid_extension_is_exploitable_for_enrolling_actor() -> None:
    snapshot = _snapshot(enrollment_flags=NO_SECURITY_EXTENSION)

    finding = ESCAnalyzer().run_check("ESC6", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "omitting the SID security extension" in finding.exploitability_reason
    assert "ESC10" not in finding.exploitability_reason
    assert "[no SID extension]" in finding.evidence[1].observed_value


def test_template_without_eku_is_an_authentication_path() -> None:
    """A certificate with no EKU is valid for any purpose, including client authentication."""
    snapshot = _snapshot(eku_oids=())

    finding = ESCAnalyzer().run_check("ESC6", snapshot)[0]

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(edit_flags=None),
        _snapshot(edit_flags=DEFAULT_EDIT_FLAGS),
        _snapshot(module="Custom.Policy"),
        _snapshot(collected=False),
    ],
)
def test_unset_or_unknown_flag_produces_no_finding(snapshot) -> None:
    assert ESC6Check().evaluate(snapshot) == []


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(published=False),
        _snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _snapshot(signatures=1),
        _snapshot(eku_oids=("1.3.6.1.5.5.7.3.1",)),
        _snapshot(disposition=0x101),
        _snapshot(security=descriptor(ace(allow=False))),
    ],
)
def test_flag_without_automatic_low_privileged_path_is_a_precondition(snapshot) -> None:
    findings = ESCAnalyzer().run_check("ESC6", snapshot)

    assert len(findings) == 1
    assert findings[0].title.startswith("ESC6 (precondition)")
    assert findings[0].severity == "medium"
    assert findings[0].exploitability is ExploitabilityStatus.NOT_EXPLOITABLE


def test_environment_exposure_is_distinct_from_current_actor() -> None:
    snapshot = _snapshot(enrollment_sid=BUILTIN_USERS_SID)

    finding = ESCAnalyzer().run_check("ESC6", snapshot)[0]

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "cannot enroll" in finding.exploitability_reason


@pytest.mark.parametrize(
    ("snapshot", "reason"),
    [
        (_snapshot(security=b""), "could not be established"),
        (_snapshot(complete=False), "incomplete"),
        (_snapshot(disposition=None), "not confirmed automatic issuance"),
    ],
)
def test_missing_evidence_is_unknown_not_safe(snapshot, reason) -> None:
    finding = ESCAnalyzer().run_check("ESC6", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert reason in finding.exploitability_reason


def test_fingerprint_is_stable_across_scan_revisions() -> None:
    first = ESC6Check().evaluate(_snapshot())[0]
    second = ESC6Check().evaluate(_snapshot(scan_id="scan-0002"))[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id
