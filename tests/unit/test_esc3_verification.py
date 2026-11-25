import json
from dataclasses import replace

import pytest
from conftest import DOMAIN_USERS_SID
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

REPRESENTED_SID = "S-1-5-21-111-222-333-1106"
REPRESENTED_NAME = "target@example.test"


def verified_snapshot(**policy_changes):
    """A collected ESC3 path whose CA policy the parameters vary.

    No represented account is supplied: the assessment derives the permitted subjects
    from the CA's enrollment-agent ACL, so the fixture only makes one resolvable by name.
    """
    snapshot = _esc3_snapshot()
    represented = replace(
        snapshot.current_principal,
        name=REPRESENTED_NAME,
        sid=REPRESENTED_SID,
        token_sids=frozenset({REPRESENTED_SID, DOMAIN_USERS_SID}),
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
        principals=(*snapshot.principals, represented),
        certificate_authorities=(
            replace(snapshot.certificate_authorities[0], service_policy=policy),
        ),
    )


def restriction(*, subjects=(REPRESENTED_SID,), allow=True, template=None):
    """An EnrollmentAgentRights entry naming the connected actor as the agent."""
    snapshot = verified_snapshot()
    return ace(
        snapshot.current_principal.sid,
        subjects=list(subjects),
        allow=allow,
        template=snapshot.certificate_templates[1].name if template is None else template,
    )


def result(snapshot):
    return ESCAnalyzer().run_check("ESC3", snapshot)[0]


def test_unrestricted_ca_configuration_is_confirmed():
    finding = result(verified_snapshot())
    assert finding.exploitability.value == "exploitable"
    assert finding.confidence == "high"
    assert "restrictions disabled" in finding.exploitability_reason
    assert "issuance and authentication were not attempted" in finding.exploitability_reason
    assert finding.evidence[-1].attribute_name == "CA policy ESC3 configuration assessment"
    observed = finding.evidence[-1].observed_value
    assert "subjects=<any subject>" in observed
    # The card header carries the status; a source never observed earns no line.
    assert not observed.startswith("exploitable")
    assert "sources=" not in observed


def test_restricted_ca_names_the_subjects_it_permits():
    finding = result(
        verified_snapshot(restrictions_enabled=True, agent_restrictions=descriptor(restriction()))
    )
    assert finding.exploitability.value == "exploitable"
    assert finding.confidence == "high"
    # The subject is an output of the assessment, not an operator-supplied hypothesis.
    assert f"{REPRESENTED_NAME} ({REPRESENTED_SID})" in finding.exploitability_reason
    assert f"subjects={REPRESENTED_NAME} ({REPRESENTED_SID})" in (
        finding.evidence[-1].observed_value
    )


def test_unresolved_subject_sid_is_still_reported_by_sid():
    finding = result(
        verified_snapshot(
            restrictions_enabled=True,
            agent_restrictions=descriptor(restriction(subjects=("S-1-5-21-111-222-333-1199",))),
        )
    )
    assert finding.exploitability.value == "exploitable"
    assert "S-1-5-21-111-222-333-1199" in finding.exploitability_reason


@pytest.mark.parametrize(
    ("changes", "status", "reason"),
    [
        ({}, "exploitable", "restrictions disabled"),
        ({"security": descriptor()}, "not_exploitable", "denies enrollment"),
        ({"security": None}, "unknown", "could not be established"),
        ({"restrictions_enabled": None}, "unknown", "could not be established"),
        # An empty agent ACL names nobody, so no subject can be represented.
        (
            {"restrictions_enabled": True, "agent_restrictions": descriptor()},
            "not_exploitable",
            "no represented subject",
        ),
        (
            {"restrictions_enabled": True, "agent_restrictions": descriptor(null=True)},
            "exploitable",
            "any subject",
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


@pytest.mark.parametrize(
    ("rules", "status", "reason"),
    [
        # A leading deny decides the subject before the later allow is read.
        (
            (restriction(allow=False), restriction()),
            "not_exploitable",
            "no represented subject",
        ),
        ((restriction(), restriction(allow=False)), "exploitable", REPRESENTED_NAME),
        # Another template's entry does not widen this path.
        ((restriction(template="Unrelated"),), "not_exploitable", "no represented subject"),
        # An entry without subject SIDs is not given a meaning.
        ((restriction(subjects=()),), "unknown", "carries no subject SIDs"),
        # A deny on a universal SID reaches the subject the later allow names.
        (
            (restriction(subjects=("S-1-1-0",), allow=False), restriction()),
            "not_exploitable",
            "no represented subject",
        ),
        # A deny on a group may reach it; membership of that subject is not read.
        (
            (restriction(subjects=(DOMAIN_USERS_SID,), allow=False), restriction()),
            "unknown",
            "follows a deny that may cover it",
        ),
    ],
)
def test_derived_scope_respects_order_template_and_uncertainty(rules, status, reason):
    finding = result(
        verified_snapshot(restrictions_enabled=True, agent_restrictions=descriptor(*rules))
    )
    assert finding.exploitability.value == status
    assert reason in finding.exploitability_reason


def test_incomplete_collection_stays_unknown():
    snapshot = verified_snapshot()
    assert result(snapshot).exploitability.value == "exploitable"
    finding = result(replace(snapshot, complete=False))
    assert finding.exploitability.value == "unknown"
    assert "recollect before verification" in finding.exploitability_reason


def test_multiple_required_signatures_stay_unknown():
    snapshot = verified_snapshot()
    source, target = snapshot.certificate_templates
    target = replace(target, authorized_signatures_required=2)
    finding = result(replace(snapshot, certificate_templates=(source, target)))
    assert finding.exploitability.value == "unknown"
    assert "multiple authorized signatures" in finding.exploitability_reason


def test_target_subject_flags_no_longer_block_the_assessment():
    """Attribute eligibility belongs to one account, so it is checked at request time."""
    snapshot = verified_snapshot()
    source, target = snapshot.certificate_templates
    snapshot = replace(
        snapshot, certificate_templates=(source, replace(target, name_flags=0x04000000))
    )
    finding = result(snapshot)
    assert finding.exploitability.value == "exploitable"
    assert "attribute eligibility is checked when the request is made" in (
        finding.exploitability_reason
    )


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


def test_verification_survives_sqlite_and_offline_reanalysis(tmp_path):
    snapshot = verified_snapshot(
        restrictions_enabled=True, agent_restrictions=descriptor(restriction())
    )
    db = WorkspaceStore(tmp_path).open("verified")
    try:
        findings = ESCAnalyzer().analyze(snapshot)
        db.save_assessment(snapshot, findings, "scan/all")
        loaded = db.latest_snapshot()
        # SQLite sorts template records, while the fixture is in source/target order.
        assert loaded.certificate_authorities == snapshot.certificate_authorities
        assert ESCAnalyzer().analyze(loaded) == findings
        assert db.active_findings() == findings
        assert REPRESENTED_NAME in findings[0].exploitability_reason
    finally:
        db.close()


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
    monkeypatch, tmp_path, changes, status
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
        certificate_authorities=(replace(ca, service_policy=replace(policy, **changes)),),
    )
    finding = result(snapshot)
    assert finding.exploitability.value == status
    observation = next(e for e in finding.evidence if e.attribute_name == "EnrollmentAgentRights")
    assert observation.observed_value == "absent\nsource=RRP\nstatus=0x00000002"
    assert "value absent via RRP" in observation.explanation
    # Every field came over RRP, so the transport is named once.
    assert "sources=RRP (every collected field)" in finding.evidence[-1].observed_value
    assert "collection_errors=GetOfficerRights access denied" in (
        finding.evidence[-1].observed_value
    )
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


DCOM_DENIED = (
    "GetCASecurity unavailable (DCERPCException, status 0x80070005)",
    "GetOfficerRights unavailable (DCERPCException, status 0x80070005)",
)


def test_recovered_transport_errors_are_evidence_not_reasons():
    """A fallback that read every field leaves the DCOM failures in the row only."""
    finding = result(
        verified_snapshot(
            errors=DCOM_DENIED,
            field_sources=(("restrictions_enabled", "RRP"), ("security", "RRP")),
        )
    )
    assert finding.exploitability.value == "exploitable"
    assert "DCERPCException" not in finding.exploitability_reason
    observed = finding.evidence[-1].observed_value
    assert f"collection_errors={DCOM_DENIED[0]},\n{DCOM_DENIED[1]}" in observed


def test_transport_errors_still_explain_an_unknown_verdict():
    finding = result(verified_snapshot(security=None, errors=("CA policy access denied",)))
    assert finding.exploitability.value == "unknown"
    assert "CA policy access denied" in finding.exploitability_reason


def test_mixed_sources_stay_listed_per_field():
    finding = result(
        verified_snapshot(field_sources=(("restrictions_enabled", "RRP"), ("security", "MS-CSRA")))
    )
    assert "sources=restrictions_enabled=RRP, security=MS-CSRA" in (
        finding.evidence[-1].observed_value
    )


def test_card_states_the_ca_decision_once():
    from io import StringIO

    from rich.console import Console

    from ce2t.output.console import ConsoleRenderer

    finding = result(verified_snapshot(errors=DCOM_DENIED))
    output = StringIO()
    # Wide enough that no sentence wraps, so it can be counted.
    ConsoleRenderer(Console(file=output, width=400, color_system=None)).print_finding(finding)
    card = output.getvalue()
    assert card.count("CA enrollment permitted. Enrollment-agent restrictions disabled") == 1
    assert card.count("GetCASecurity unavailable") == 1


def test_universal_allow_names_the_denied_group():
    rules = (
        restriction(subjects=("S-1-5-21-111-222-333-512",), allow=False),
        restriction(subjects=("S-1-1-0",)),
    )
    finding = result(
        verified_snapshot(restrictions_enabled=True, agent_restrictions=descriptor(*rules))
    )
    assert finding.exploitability.value == "exploitable"
    assert "any subject except members of: S-1-5-21-111-222-333-512" in (
        finding.exploitability_reason
    )
