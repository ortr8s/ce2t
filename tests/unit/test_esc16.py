from dataclasses import replace

import pytest
from conftest import snapshot_factory
from test_ca_policy import ace, descriptor

from ce2t.analysis.checks.esc16 import ESC16Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import ExploitabilityStatus
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import PEND_ALL_REQUESTS, SZOID_NTDS_CA_SECURITY_EXT

MODULE = "CertificateAuthority_MicrosoftDefault.Policy"


def _snapshot(
    *,
    disabled=(SZOID_NTDS_CA_SECURITY_EXT,),
    security=None,
    disposition=1,
    collected=True,
    **factory,
):
    snapshot = snapshot_factory(name_flags=0, **factory)
    policy = CAServicePolicy(
        security=descriptor(ace()) if security is None else security,
        policy_module=MODULE,
        request_disposition=disposition,
        edit_flags=0x0011014E,
        disabled_extensions=disabled,
        field_sources=(("disabled_extensions", "MS-CSRA"),),
    )
    authority = replace(
        snapshot.certificate_authorities[0], service_policy=policy if collected else None
    )
    return replace(snapshot, certificate_authorities=(authority,))


def test_disabled_sid_extension_with_enrollable_template_is_reported() -> None:
    findings = ESCAnalyzer().run_check("ESC16", _snapshot())

    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    assert not finding.title.startswith("ESC16 (precondition)")
    assert finding.affected_object == "TEST-CA"
    assert finding.evidence[0].attribute_name == f"PolicyModules\\{MODULE}\\DisableExtensionList"
    assert finding.evidence[0].observed_value == f"{SZOID_NTDS_CA_SECURITY_EXT}\nsource=MS-CSRA"
    assert "ESC1" in finding.evidence[1].observed_value


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(disabled=None),
        _snapshot(disabled=()),
        _snapshot(disabled=("2.5.29.17",)),
        _snapshot(collected=False),
    ],
)
def test_enabled_or_unknown_extension_produces_no_finding(snapshot) -> None:
    assert ESC16Check().evaluate(snapshot) == []


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(published=False),
        _snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _snapshot(eku_oids=("1.3.6.1.5.5.7.3.1",)),
        _snapshot(disposition=0x101),
        _snapshot(security=descriptor(ace(allow=False))),
    ],
)
def test_without_automatic_low_privileged_path_is_a_precondition(snapshot) -> None:
    finding = ESCAnalyzer().run_check("ESC16", snapshot)[0]

    assert finding.title.startswith("ESC16 (precondition)")
    assert finding.severity == "medium"


@pytest.mark.parametrize("snapshot", [_snapshot(), _snapshot(published=False)])
def test_exploitability_is_always_unknown_because_dc_binding_is_not_read(snapshot) -> None:
    finding = ESCAnalyzer().run_check("ESC16", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "StrongCertificateBindingEnforcement" in finding.exploitability_reason
    assert "only way to verify this vulnerability exists is to exploit it" in (
        finding.exploitability_reason
    )
    assert "only way to verify" not in finding.description


def test_fingerprint_is_stable_across_scan_revisions() -> None:
    first = ESC16Check().evaluate(_snapshot())[0]
    second = ESC16Check().evaluate(_snapshot(scan_id="scan-0002"))[0]

    assert first.fingerprint == second.fingerprint
