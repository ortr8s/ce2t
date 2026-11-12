import json
from dataclasses import replace

import pytest
from impacket import system_errors
from test_ca_policy import ace, descriptor
from test_ca_rrp import PAYLOAD, fake_registry
from test_esc3 import _esc3_snapshot

from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import TemplatePublication
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca import rrp_worker as ca_rrp
from ce2t.transport.ca.policy import CAPolicyReader
from ce2t.workspace.store import WorkspaceStore


def verified_snapshot(**policy_changes):
    snapshot = _esc3_snapshot()
    target = replace(
        snapshot.current_principal,
        name="target@example.test",
        sid="S-1-5-21-111-222-333-1106",
        token_sids=frozenset({"S-1-5-21-111-222-333-1106", "S-1-5-21-111-222-333-513"}),
    )
    policy = CAServicePolicy(
        security=descriptor(ace()),
        restrictions_enabled=False,
        policy_module="CertificateAuthority_MicrosoftDefault.Policy",
        request_disposition=1,
    )
    policy = replace(policy, **policy_changes)
    return replace(
        snapshot,
        esc3_target=target,
        certificate_authorities=(
            replace(snapshot.certificate_authorities[0], service_policy=policy),
        ),
    )


def result(snapshot):
    return ESCAnalyzer().run_check("ESC3", snapshot)[0]


def test_unrestricted_ca_configuration_is_confirmed():
    finding = result(verified_snapshot())
    assert finding.exploitability.value == "exploitable"
    assert finding.confidence == "high"
    assert "target@example.test" in finding.exploitability_reason
    assert "issuance and authentication were not attempted" in finding.exploitability_reason
    assert finding.evidence[-1].attribute_name == "CA policy ESC3 configuration assessment"


@pytest.mark.parametrize(
    ("changes", "status", "reason"),
    [
        ({"security": descriptor()}, "not_exploitable", "denies enrollment"),
        ({"security": None}, "unknown", "could not be established"),
        ({"restrictions_enabled": None}, "unknown", "could not be established"),
        (
            {"restrictions_enabled": True, "agent_restrictions": descriptor()},
            "not_exploitable",
            "restrictions block",
        ),
        ({"restrictions_enabled": True, "agent_restrictions": b"bad"}, "unknown", "Malformed"),
        ({"restrictions_enabled": True, "agent_restrictions": None}, "unknown", "established"),
        ({"request_disposition": 0x101}, "not_exploitable", "manual approval"),
        ({"request_disposition": None}, "unknown", "issuance policy"),
        ({"request_disposition": 42}, "unknown", "disposition"),
        ({"policy_module": "Custom.Policy"}, "unknown", "custom"),
    ],
)
def test_policy_decisions(changes, status, reason):
    finding = result(verified_snapshot(**changes))
    assert finding.exploitability.value == status
    assert reason in finding.exploitability_reason


def test_restricted_ca_can_still_permit_selected_target():
    snapshot = verified_snapshot()
    rule = ace(
        snapshot.current_principal.sid,
        subjects=[snapshot.esc3_target.sid],
        template=snapshot.certificate_templates[1].name,
    )
    finding = result(
        verified_snapshot(restrictions_enabled=True, agent_restrictions=descriptor(rule))
    )
    assert finding.exploitability.value == "exploitable"


@pytest.mark.parametrize(
    ("policy_changes", "status"),
    [
        ({}, "exploitable"),
        ({"security": descriptor()}, "not_exploitable"),
        ({"security": None}, "unknown"),
        ({"request_disposition": 0x101}, "not_exploitable"),
        ({"policy_module": "Custom.Policy"}, "unknown"),
        ({"restrictions_enabled": True, "agent_restrictions": descriptor()}, "not_exploitable"),
        (
            {"restrictions_enabled": True, "agent_restrictions": descriptor(null=True)},
            "exploitable",
        ),
        ({"restrictions_enabled": True, "agent_restrictions": b"bad"}, "unknown"),
        ({"restrictions_enabled": None}, "unknown"),
    ],
)
def test_automatic_scan_evaluates_ca_without_represented_user(policy_changes, status):
    snapshot = replace(verified_snapshot(**policy_changes), esc3_target=None)
    finding = result(snapshot)
    assert finding.exploitability.value == status
    assert "template/CA configuration assessment" in finding.exploitability_reason
    assert "individual represented-user attributes and eligibility were not assessed" in (
        finding.exploitability_reason
    )
    assert "verify esc3" not in finding.exploitability_reason
    assert "set ESC3_TARGET" not in finding.exploitability_reason


def test_automatic_scan_does_not_invent_missing_target_attributes():
    snapshot = replace(verified_snapshot(), esc3_target=None)
    source, target = snapshot.certificate_templates
    snapshot = replace(
        snapshot, certificate_templates=(source, replace(target, name_flags=0x04000000))
    )
    finding = result(snapshot)
    assert finding.exploitability.value == "exploitable"
    assert "attributes and eligibility were not assessed" in finding.exploitability_reason
    assert finding.confidence == "medium"


def test_automatic_restricted_scope_never_assumes_a_specific_user_is_allowed():
    snapshot = verified_snapshot()
    rule = ace(snapshot.current_principal.sid, subjects=[snapshot.esc3_target.sid])
    snapshot = replace(
        verified_snapshot(restrictions_enabled=True, agent_restrictions=descriptor(rule)),
        esc3_target=None,
    )
    finding = result(snapshot)
    assert finding.exploitability.value == "unknown"
    assert "subject-specific" in finding.exploitability_reason


def test_multiple_ca_aggregation_permit_beats_deny_unknown_beats_all_denied():
    denied = verified_snapshot(security=descriptor())
    second = replace(denied.certificate_authorities[0], stable_id="ca-2", name="Second")
    snapshot = replace(
        denied,
        certificate_authorities=(*denied.certificate_authorities, second),
        publications=(
            *denied.publications,
            *(
                TemplatePublication("ca-2", template.stable_id)
                for template in denied.certificate_templates
            ),
        ),
    )
    assert result(snapshot).exploitability.value == "not_exploitable"
    second = replace(second, service_policy=None)
    snapshot = replace(
        snapshot, certificate_authorities=(snapshot.certificate_authorities[0], second)
    )
    assert result(snapshot).exploitability.value == "unknown"
    second = replace(
        second, service_policy=verified_snapshot().certificate_authorities[0].service_policy
    )
    snapshot = replace(
        snapshot, certificate_authorities=(snapshot.certificate_authorities[0], second)
    )
    assert result(snapshot).exploitability.value == "exploitable"


def test_unrestricted_path_needs_no_target_but_incomplete_token_stays_unknown():
    snapshot = verified_snapshot()
    assert result(replace(snapshot, esc3_target=None)).exploitability.value == "exploitable"
    assert (
        result(
            replace(snapshot, esc3_verification_errors=("tokenGroups unavailable",))
        ).exploitability.value
        == "unknown"
    )
    assert result(replace(snapshot, complete=False)).exploitability.value == "unknown"


def test_target_required_mail_attribute_and_multiple_signatures():
    snapshot = verified_snapshot()
    source, target = snapshot.certificate_templates
    target = replace(target, name_flags=0x04000000)
    snapshot = replace(snapshot, certificate_templates=(source, target))
    assert "mail" in result(snapshot).exploitability_reason
    assert result(snapshot).exploitability.value == "not_exploitable"
    snapshot = replace(snapshot, esc3_target_attributes=(("mail", "target@example.test"),))
    assert result(snapshot).exploitability.value == "exploitable"
    target = replace(target, authorized_signatures_required=2)
    assert (
        result(replace(snapshot, certificate_templates=(source, target))).exploitability.value
        == "unknown"
    )


def test_verification_survives_sqlite_and_offline_reanalysis(tmp_path):
    snapshot = verified_snapshot()
    snapshot = replace(snapshot, esc3_target_attributes=(("mail", "target@example.test"),))
    db = WorkspaceStore(tmp_path).open("verified")
    try:
        findings = ESCAnalyzer().analyze(snapshot)
        db.save_assessment(snapshot, findings, "verify/esc3")
        loaded = db.latest_snapshot()
        # SQLite sorts template records, while the fixture is in source/target order.
        assert loaded.esc3_target == snapshot.esc3_target
        assert loaded.esc3_target_attributes == snapshot.esc3_target_attributes
        assert loaded.certificate_authorities == snapshot.certificate_authorities
        assert ESCAnalyzer().analyze(loaded) == findings
        assert db.active_findings() == findings
    finally:
        db.close()


@pytest.mark.parametrize("selected_target", [False, True])
@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({}, "exploitable"),
        ({"security": descriptor()}, "not_exploitable"),
        ({"security": None}, "unknown"),
        ({"request_disposition": 0x101}, "not_exploitable"),
        ({"request_disposition": None}, "unknown"),
        ({"policy_module": "Custom.Policy"}, "unknown"),
    ],
)
def test_rrp_absence_flows_through_scan_and_offline_reanalysis(
    monkeypatch, tmp_path, changes, status, selected_target
):
    fake_registry(monkeypatch, {
        "EnrollmentAgentRights": ca_rrp.rrp.DCERPCSessionError(
            error_code=system_errors.ERROR_FILE_NOT_FOUND
        ),
    })

    def worker(module, payload, timeout):
        if module == "ce2t.transport.ca.csra_worker":
            return CAServicePolicy(errors=("GetOfficerRights access denied",))
        assert module == "ce2t.transport.ca.rrp_worker"
        return ca_rrp.collect(json.loads(payload))

    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(worker))
    snapshot = verified_snapshot()
    ca = snapshot.certificate_authorities[0]
    policy = CAPolicyReader().collect(
        ca, PAYLOAD["domain"], CredentialMaterial(PAYLOAD["username"], PAYLOAD["secret"])
    )
    assert policy.restrictions_enabled is False
    assert policy.agent_restrictions_observation.outcome == "absent"
    assert policy.agent_restrictions_observation.status == 2
    assert dict(policy.field_sources)["restrictions_enabled"] == "RRP"
    snapshot = replace(
        snapshot,
        esc3_target=snapshot.esc3_target if selected_target else None,
        certificate_authorities=(replace(ca, service_policy=replace(policy, **changes)),),
    )
    finding = result(snapshot)
    assert finding.exploitability.value == status
    observation = next(e for e in finding.evidence if e.attribute_name == "EnrollmentAgentRights")
    assert observation.observed_value == "absent; source=RRP; status=0x00000002"
    assert "value absent via RRP" in observation.explanation
    assert "restrictions_enabled=RRP" in finding.evidence[-1].observed_value
    if status == "exploitable":
        assert "value absent via RRP" in finding.exploitability_reason
    db = WorkspaceStore(tmp_path).open("absence")
    try:
        db.save_assessment(snapshot, [finding], "scan/all")
        loaded = db.latest_snapshot()
        assert loaded.certificate_authorities == snapshot.certificate_authorities
        assert result(loaded) == finding
    finally:
        db.close()
