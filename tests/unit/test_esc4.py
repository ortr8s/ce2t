from dataclasses import replace

import pytest
from conftest import DOMAIN_SID, DOMAIN_USERS_SID, snapshot_factory

from ce2t.analysis.acl_analyzer import ACLAnalyzer
from ce2t.analysis.checks.esc4 import ESC4Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import AccessControlEntry, ExploitabilityStatus, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_WRITE_PROP,
    AUTHENTICATED_USERS_SID,
    BUILTIN_USERS_SID,
    DS_GENERIC_ALL,
    DS_GENERIC_WRITE,
    GENERIC_ALL,
    GENERIC_WRITE,
    OWNER_RIGHTS_SID,
    PEND_ALL_REQUESTS,
    PKI_CERTIFICATE_NAME_FLAG_GUID,
    WRITE_DACL,
    WRITE_OWNER,
)


def _snapshot(mask=WRITE_DACL, *, sid=DOMAIN_USERS_SID, published=True, **ace_options):
    snapshot = snapshot_factory(name_flags=0, published=published)
    template = snapshot.certificate_templates[0]
    sd = template.security_descriptor
    descriptor = replace(sd, dacl=sd.dacl + (AccessControlEntry(sid, mask, True, **ace_options),))
    return replace(
        snapshot,
        certificate_templates=(
            replace(
                template,
                security_descriptor=descriptor,
            ),
        ),
    )


@pytest.mark.parametrize(
    ("mask", "right"),
    [
        (GENERIC_ALL, "GenericAll"),
        (DS_GENERIC_ALL, "GenericAll"),
        (GENERIC_WRITE, "GenericWrite"),
        (DS_GENERIC_WRITE, "GenericWrite"),
        (ADS_RIGHT_DS_WRITE_PROP, "WriteProperty (all properties)"),
        (WRITE_DACL, "WriteDacl"),
        (WRITE_OWNER, "WriteOwner"),
    ],
)
def test_effective_control_detected_with_explained_downstream_uncertainty(mask, right):
    findings = ESCAnalyzer().run_check("ESC4", _snapshot(mask))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.confidence == "high"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert right in finding.exploitability_reason
    assert "not been verified" in finding.exploitability_reason
    assert any(right in item.observed_value for item in finding.evidence)
    assert finding.prerequisites


def test_ownership_enables_control_without_explicit_grant():
    snapshot = snapshot_factory(name_flags=0)
    template = snapshot.certificate_templates[0]
    descriptor = replace(template.security_descriptor, owner_sid=snapshot.current_principal.sid)
    snapshot = replace(
        snapshot,
        certificate_templates=(
            replace(
                template,
                security_descriptor=descriptor,
            ),
        ),
    )
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert "Owner (WriteDacl)" in finding.exploitability_reason


def test_owner_rights_override_prevents_implicit_takeover():
    snapshot = snapshot_factory(name_flags=0)
    template = snapshot.certificate_templates[0]
    descriptor = SecurityDescriptor(
        owner_sid=snapshot.current_principal.sid,
        dacl=(AccessControlEntry(OWNER_RIGHTS_SID, WRITE_DACL, False),),
    )
    assert (
        ESC4Check().evaluate(
            replace(
                snapshot,
                certificate_templates=(
                    replace(
                        template,
                        security_descriptor=descriptor,
                    ),
                ),
            )
        )
        == []
    )


@pytest.mark.parametrize("mask", [WRITE_DACL, GENERIC_ALL, GENERIC_WRITE])
def test_inherit_only_grant_is_not_effective_on_template(mask):
    assert ESC4Check().evaluate(_snapshot(mask, inherit_only=True)) == []


def test_inherited_effective_grant_is_detected():
    assert len(ESC4Check().evaluate(_snapshot(inherited=True))) == 1


def test_broad_deny_overrides_group_allow():
    snapshot = _snapshot()
    template = snapshot.certificate_templates[0]
    sd = template.security_descriptor
    deny = AccessControlEntry(AUTHENTICATED_USERS_SID, WRITE_DACL, False)
    template = replace(template, security_descriptor=replace(sd, dacl=(deny,) + sd.dacl))
    assert ESC4Check().evaluate(replace(snapshot, certificate_templates=(template,))) == []


def test_privileged_only_permissions_are_not_environment_exposure():
    assert ESC4Check().evaluate(_snapshot(sid=f"{DOMAIN_SID}-512")) == []


def test_environment_exposure_is_separate_from_current_actor():
    finding = ESCAnalyzer().run_check("ESC4", _snapshot(sid=BUILTIN_USERS_SID))[0]
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "no confirmed template-control path" in finding.exploitability_reason


def test_unpublished_template_still_has_control_finding_but_cannot_issue():
    finding = ESCAnalyzer().run_check("ESC4", _snapshot(published=False))[0]
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "unpublished" in finding.exploitability_reason


def test_existing_issuance_controls_do_not_hide_full_control():
    snapshot = _snapshot(GENERIC_ALL)
    template = replace(
        snapshot.certificate_templates[0],
        enrollment_flags=PEND_ALL_REQUESTS,
        authorized_signatures_required=2,
        eku_oids=("1.3.6.1.5.5.7.3.1",),
    )
    assert len(ESC4Check().evaluate(replace(snapshot, certificate_templates=(template,)))) == 1


def test_unrelated_attribute_write_does_not_grant_template_control():
    snapshot = _snapshot(
        ADS_RIGHT_DS_WRITE_PROP, object_type="00000000-0000-0000-0000-000000000001"
    )
    assert ESC4Check().evaluate(snapshot) == []
    assert not ACLAnalyzer.has_write_property(
        snapshot.certificate_templates[0].security_descriptor, snapshot.current_principal
    )


def test_name_flag_write_can_create_esc1_when_other_conditions_present():
    snapshot = _snapshot(ADS_RIGHT_DS_WRITE_PROP, object_type=PKI_CERTIFICATE_NAME_FLAG_GUID)
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert "msPKI-Certificate-Name-Flag -> ESC1" in finding.exploitability_reason


@pytest.mark.parametrize(
    "changes",
    [
        {"enrollment_flags": PEND_ALL_REQUESTS},
        {"authorized_signatures_required": 1},
        {"eku_oids": ("1.3.6.1.5.5.7.3.1",)},
    ],
)
def test_name_flag_write_alone_cannot_remove_other_issuance_controls(changes):
    snapshot = _snapshot(ADS_RIGHT_DS_WRITE_PROP, object_type=PKI_CERTIFICATE_NAME_FLAG_GUID)
    template = replace(snapshot.certificate_templates[0], **changes)
    assert ESC4Check().evaluate(replace(snapshot, certificate_templates=(template,))) == []


def test_name_flag_path_requires_same_principals_enrollment():
    snapshot = _snapshot(ADS_RIGHT_DS_WRITE_PROP, object_type=PKI_CERTIFICATE_NAME_FLAG_GUID)
    template = snapshot.certificate_templates[0]
    sd = template.security_descriptor
    template = replace(template, security_descriptor=replace(sd, dacl=sd.dacl[1:]))
    assert ESC4Check().evaluate(replace(snapshot, certificate_templates=(template,))) == []


def test_missing_and_legacy_acl_evidence_cannot_confirm_esc4():
    snapshot = _snapshot()
    template = snapshot.certificate_templates[0]
    for descriptor in (None, replace(template.security_descriptor, access_evidence_complete=False)):
        assert (
            ESC4Check().evaluate(
                replace(
                    snapshot,
                    certificate_templates=(
                        replace(
                            template,
                            security_descriptor=descriptor,
                        ),
                    ),
                )
            )
            == []
        )


def test_template_fingerprint_is_stable_across_scans():
    snapshot = _snapshot()
    first = ESC4Check().evaluate(snapshot)[0]
    second = ESC4Check().evaluate(replace(snapshot, scan_id="second"))[0]
    assert first.fingerprint == second.fingerprint
    assert first.id != second.id


def test_unresolved_property_set_deny_prevents_claiming_name_flag_path():
    snapshot = _snapshot(ADS_RIGHT_DS_WRITE_PROP, object_type=PKI_CERTIFICATE_NAME_FLAG_GUID)
    template = snapshot.certificate_templates[0]
    sd = template.security_descriptor
    deny = AccessControlEntry(
        AUTHENTICATED_USERS_SID,
        ADS_RIGHT_DS_WRITE_PROP,
        False,
        object_type="00000000-0000-0000-0000-000000000001",
    )
    template = replace(template, security_descriptor=replace(sd, dacl=(deny,) + sd.dacl))
    assert ESC4Check().evaluate(replace(snapshot, certificate_templates=(template,))) == []


def _with_policy(snapshot, **changes):
    from test_ca_policy import ace, descriptor

    from ce2t.models.ca_policy import CAServicePolicy

    policy = CAServicePolicy(
        security=descriptor(ace()),
        policy_module="CertificateAuthority_MicrosoftDefault.Policy",
        request_disposition=1,
        field_sources=(("security", "RRP"),),
    )
    return replace(
        snapshot,
        certificate_authorities=(
            replace(snapshot.certificate_authorities[0], service_policy=replace(policy, **changes)),
        ),
    )


@pytest.mark.parametrize("mask", [GENERIC_ALL, GENERIC_WRITE, WRITE_DACL, WRITE_OWNER])
def test_downstream_permits_supported_configuration_without_executing_it(mask):
    snapshot = _with_policy(_snapshot(mask))
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "automatic issuance" in finding.exploitability_reason
    assert "authentication were not attempted" in finding.exploitability_reason
    assert "identity mapping remain unverified" in finding.exploitability_reason
    assert "security_source=RRP" in finding.evidence[-1].observed_value
    assert "Hypothetical permissions only" in finding.evidence[-2].explanation
    # The decisions are stated once, under the card's Exploitability Reason.
    assert "automatic issuance" not in finding.evidence[-1].explanation
    assert "rewriting the DACL" not in finding.evidence[-2].explanation


@pytest.mark.parametrize(
    ("changes", "expected", "reason"),
    [
        ({"security": None}, "unknown", "could not be established"),
        ({"security": b"bad"}, "unknown", "Malformed"),
        ({"policy_module": "Custom.Policy"}, "unknown", "custom"),
        ({"policy_module": ""}, "unknown", "unavailable"),
        ({"request_disposition": None}, "unknown", "unavailable"),
        ({"request_disposition": 0x101}, "not_exploitable", "manual approval"),
        ({"request_disposition": 0}, "unknown", "not confirmed automatic"),
    ],
)
def test_downstream_distinguishes_policy_blocks_from_missing_evidence(changes, expected, reason):
    finding = ESCAnalyzer().run_check("ESC4", _with_policy(_snapshot(), **changes))[0]
    assert finding.exploitability.value == expected
    assert reason in finding.exploitability_reason


def test_ca_service_denial_overrides_ldap_ca_object_permissions():
    from test_ca_policy import descriptor

    snapshot = _with_policy(_snapshot(), security=descriptor())
    ca = snapshot.certificate_authorities[0]
    # The LDAP object's NULL DACL grants all LDAP rights, not CA service enrollment.
    snapshot = replace(
        snapshot,
        certificate_authorities=(
            replace(
                ca, security_descriptor=SecurityDescriptor(owner_sid=None, dacl=(), null_dacl=True)
            ),
        ),
    )
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "CA service ACL denies enrollment" in finding.exploitability_reason


@pytest.mark.parametrize("mask", [GENERIC_WRITE, ADS_RIGHT_DS_WRITE_PROP, WRITE_DACL])
def test_property_control_cannot_grant_template_enrollment_but_dacl_control_can(mask):
    snapshot = _with_policy(_snapshot(mask))
    template = snapshot.certificate_templates[0]
    sd = template.security_descriptor
    snapshot = replace(
        snapshot,
        certificate_templates=(
            replace(template, security_descriptor=replace(sd, dacl=sd.dacl[1:])),
        ),
    )
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert finding.exploitability is (
        ExploitabilityStatus.EXPLOITABLE
        if mask == WRITE_DACL
        else ExploitabilityStatus.NOT_EXPLOITABLE
    )
    if mask != WRITE_DACL:
        assert "cannot establish enrollment" in finding.exploitability_reason


def test_write_owner_cannot_bypass_owner_rights_deny():
    snapshot = _with_policy(_snapshot(WRITE_OWNER))
    template = snapshot.certificate_templates[0]
    sd = template.security_descriptor
    snapshot = replace(
        snapshot,
        certificate_templates=(
            replace(
                template,
                security_descriptor=replace(
                    sd,
                    dacl=(
                        AccessControlEntry(OWNER_RIGHTS_SID, WRITE_DACL, False),
                        *sd.dacl,
                    ),
                ),
            ),
        ),
    )
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "cannot establish the supported" in finding.exploitability_reason


def test_broad_control_can_remove_template_approval_but_not_ca_approval():
    snapshot = _with_policy(_snapshot(WRITE_DACL))
    template = snapshot.certificate_templates[0]
    snapshot = replace(
        snapshot,
        certificate_templates=(
            replace(template, enrollment_flags=PEND_ALL_REQUESTS, authorized_signatures_required=2),
        ),
    )
    assert ESCAnalyzer().run_check("ESC4", snapshot)[0].exploitability is (
        ExploitabilityStatus.EXPLOITABLE
    )
    assert (
        ESCAnalyzer()
        .run_check("ESC4", _with_policy(snapshot, request_disposition=0x101))[0]
        .exploitability
        is ExploitabilityStatus.NOT_EXPLOITABLE
    )


def test_partial_directory_evidence_is_not_used_for_positive_downstream_verdict():
    snapshot = replace(
        _with_policy(_snapshot()), complete=False, collection_errors=("token missing",)
    )
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "incomplete directory/token" in finding.exploitability_reason


def test_incomplete_actor_token_cannot_confirm_a_template_control_denial():
    snapshot = replace(_with_policy(_snapshot(sid=BUILTIN_USERS_SID)), complete=False)
    finding = ESCAnalyzer().run_check("ESC4", snapshot)[0]
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "incomplete directory/token" in finding.exploitability_reason


def test_multiple_ca_decisions_and_provenance_survive_offline_reanalysis(tmp_path):
    from test_ca_policy import ace, descriptor

    from ce2t.models import TemplatePublication
    from ce2t.workspace.store import WorkspaceStore

    snapshot = _with_policy(_snapshot(), security=descriptor())
    ca = snapshot.certificate_authorities[0]
    other = replace(ca, stable_id="other-ca", name="Other CA", service_policy=None)
    snapshot = replace(
        snapshot,
        certificate_authorities=(ca, other),
        publications=(
            *snapshot.publications,
            TemplatePublication("other-ca", snapshot.certificate_templates[0].stable_id),
        ),
    )
    assert (
        ESCAnalyzer().run_check("ESC4", snapshot)[0].exploitability is ExploitabilityStatus.UNKNOWN
    )
    other = replace(other, service_policy=replace(ca.service_policy, security=descriptor(ace())))
    snapshot = replace(snapshot, certificate_authorities=(ca, other))
    findings = ESCAnalyzer().analyze(snapshot)
    assert (
        next(f for f in findings if f.esc_id == "ESC4").exploitability
        is ExploitabilityStatus.EXPLOITABLE
    )
    db = WorkspaceStore(tmp_path).open("downstream")
    try:
        db.save_assessment(snapshot, findings, "scan/all")
        loaded = db.latest_snapshot()
        assert sorted(loaded.certificate_authorities, key=lambda ca: ca.stable_id) == sorted(
            snapshot.certificate_authorities, key=lambda ca: ca.stable_id
        )
        assert ESCAnalyzer().analyze(loaded) == findings
    finally:
        db.close()


def test_downstream_row_omits_status_and_an_unobserved_source():
    snapshot = _with_policy(_snapshot(WRITE_DACL), field_sources=())
    observed = ESCAnalyzer().run_check("ESC4", snapshot)[0].evidence[-1].observed_value
    # The card header carries the status; a source never observed earns no line.
    assert observed.startswith("actor=")
    assert "security_source" not in observed
