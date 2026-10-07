from dataclasses import replace

import pytest
from conftest import DOMAIN_USERS_SID, snapshot_factory

from ce2t.analysis.checks.esc3 import ESC3_TARGET_ATTRIBUTE, ESC3Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import Principal, PrincipalType, TemplatePublication
from ce2t.models.constants import (
    ANY_PURPOSE_OID,
    BUILTIN_USERS_SID,
    CERTIFICATE_REQUEST_AGENT_OID,
    CLIENT_AUTH_OID,
    PEND_ALL_REQUESTS,
)


def _esc3_snapshot(*, target_schema: int = 2):
    snapshot = snapshot_factory(name_flags=0, eku_oids=(CERTIFICATE_REQUEST_AGENT_OID,))
    source = replace(
        snapshot.certificate_templates[0],
        stable_id="agent-template-guid",
        name="EnrollmentAgent",
        display_name="Enrollment Agent",
        distinguished_name=snapshot.certificate_templates[0].distinguished_name.replace(
            "CN=ESC1,", "CN=EnrollmentAgent,"
        ),
    )
    target = replace(
        source,
        stable_id="target-template-guid",
        name="OnBehalfOfTarget",
        display_name="On Behalf Of Target",
        distinguished_name=source.distinguished_name.replace(
            "CN=EnrollmentAgent,", "CN=OnBehalfOfTarget,"
        ),
        schema_version=target_schema,
        eku_oids=(CLIENT_AUTH_OID,),
        application_policy_oids=(),
        authorized_signatures_required=0 if target_schema == 1 else 1,
        ra_application_policy_oids=(() if target_schema == 1 else (CERTIFICATE_REQUEST_AGENT_OID,)),
    )
    authority = replace(
        snapshot.certificate_authorities[0],
        published_template_names=(source.name, target.name),
    )
    return replace(
        snapshot,
        certificate_authorities=(authority,),
        certificate_templates=(source, target),
        publications=(
            TemplatePublication(ca_id=authority.stable_id, template_id=source.stable_id),
            TemplatePublication(ca_id=authority.stable_id, template_id=target.stable_id),
        ),
    )


def test_complete_source_and_target_chain_produces_evidence_rich_finding() -> None:
    snapshot = _esc3_snapshot()

    raw_findings = ESC3Check().evaluate(snapshot)
    findings = ESCAnalyzer().run_check("ESC3", snapshot)

    assert len(raw_findings) == 1
    assert len(findings) == 1
    finding = findings[0]
    assert finding.esc_id == "ESC3"
    assert finding.affected_object == "Enrollment Agent -> On Behalf Of Target"
    assert finding.severity == "critical"
    assert finding.confidence == "medium"
    assert finding.exploitability.value == "unknown"
    assert "CA-level enrollment rights" in finding.exploitability_reason
    assert len(finding.evidence) == 13
    target_evidence = next(
        evidence
        for evidence in finding.evidence
        if evidence.attribute_name == ESC3_TARGET_ATTRIBUTE
    )
    assert target_evidence.source_dn == snapshot.certificate_templates[1].distinguished_name
    assert finding.prerequisites[1].startswith("CA enrollment-agent restrictions")


@pytest.mark.parametrize(
    ("attribute", "value"),
    [
        ("application_policy_oids", (CLIENT_AUTH_OID,)),
        ("enrollment_flags", PEND_ALL_REQUESTS),
        ("authorized_signatures_required", 1),
        ("security_descriptor", None),
    ],
)
def test_ineligible_source_does_not_produce_esc3(attribute, value) -> None:
    snapshot = _esc3_snapshot()
    source, target = snapshot.certificate_templates
    source = replace(source, **{attribute: value})

    assert ESC3Check().evaluate(replace(snapshot, certificate_templates=(source, target))) == []


@pytest.mark.parametrize(
    ("attribute", "value"),
    [
        ("enrollment_flags", PEND_ALL_REQUESTS),
        ("eku_oids", ("1.3.6.1.5.5.7.3.1",)),
        ("authorized_signatures_required", 0),
        ("ra_application_policy_oids", ("1.2.3.4",)),
        ("security_descriptor", None),
    ],
)
def test_ineligible_version_two_target_does_not_produce_esc3(attribute, value) -> None:
    snapshot = _esc3_snapshot()
    source, target = snapshot.certificate_templates
    target = replace(target, **{attribute: value})

    assert ESC3Check().evaluate(replace(snapshot, certificate_templates=(source, target))) == []


@pytest.mark.parametrize("target_eku", [(CLIENT_AUTH_OID,), ()])
def test_schema_one_authentication_or_unconstrained_target_is_compatible(target_eku) -> None:
    snapshot = _esc3_snapshot(target_schema=1)
    source, target = snapshot.certificate_templates
    target = replace(target, eku_oids=target_eku)

    findings = ESC3Check().evaluate(replace(snapshot, certificate_templates=(source, target)))

    assert len(findings) == 1


def test_source_with_any_purpose_is_limited_to_schema_one_target() -> None:
    version_two = _esc3_snapshot()
    source, target = version_two.certificate_templates
    source = replace(
        source,
        eku_oids=(CERTIFICATE_REQUEST_AGENT_OID, ANY_PURPOSE_OID),
    )
    version_two = replace(version_two, certificate_templates=(source, target))

    version_one = _esc3_snapshot(target_schema=1)
    version_one_source, version_one_target = version_one.certificate_templates
    version_one_source = replace(
        version_one_source,
        eku_oids=(CERTIFICATE_REQUEST_AGENT_OID, ANY_PURPOSE_OID),
    )
    version_one = replace(
        version_one,
        certificate_templates=(version_one_source, version_one_target),
    )

    assert ESC3Check().evaluate(version_two) == []
    assert len(ESC3Check().evaluate(version_one)) == 1


def test_templates_must_be_published_by_the_same_ca() -> None:
    snapshot = _esc3_snapshot()
    source, target = snapshot.certificate_templates
    first_ca = replace(snapshot.certificate_authorities[0], published_template_names=(source.name,))
    second_ca = replace(
        first_ca,
        stable_id="second-ca-guid",
        name="SECOND-CA",
        published_template_names=(target.name,),
    )
    snapshot = replace(
        snapshot,
        certificate_authorities=(first_ca, second_ca),
        publications=(
            TemplatePublication(ca_id=first_ca.stable_id, template_id=source.stable_id),
            TemplatePublication(ca_id=second_ca.stable_id, template_id=target.stable_id),
        ),
    )

    assert ESC3Check().evaluate(snapshot) == []


@pytest.mark.parametrize("missing_template_index", [0, 1])
def test_both_templates_must_be_published(missing_template_index) -> None:
    snapshot = _esc3_snapshot()
    missing_id = snapshot.certificate_templates[missing_template_index].stable_id
    publications = tuple(
        publication
        for publication in snapshot.publications
        if publication.template_id != missing_id
    )

    assert ESC3Check().evaluate(replace(snapshot, publications=publications)) == []


def test_one_low_privileged_principal_must_be_able_to_enroll_in_both_templates() -> None:
    snapshot = _esc3_snapshot()
    source, target = snapshot.certificate_templates
    target_descriptor = (
        snapshot_factory(enrollment_sid=BUILTIN_USERS_SID)
        .certificate_templates[0]
        .security_descriptor
    )
    target = replace(target, security_descriptor=target_descriptor)

    assert ESC3Check().evaluate(
        replace(snapshot, certificate_templates=(source, target))
    ) == []


def test_broad_group_path_does_not_depend_on_the_scanning_account() -> None:
    snapshot = _esc3_snapshot()
    source, target = snapshot.certificate_templates
    source = replace(
        source,
        security_descriptor=snapshot_factory(enrollment_sid="S-1-1-0")
        .certificate_templates[0]
        .security_descriptor,
    )
    target = replace(
        target,
        security_descriptor=snapshot_factory(enrollment_sid="S-1-5-11")
        .certificate_templates[0]
        .security_descriptor,
    )
    administrator = replace(snapshot.current_principal, privileged=True)
    resolved_builtins = tuple(
        Principal(
            sid=sid,
            name=name,
            distinguished_name="",
            principal_type=PrincipalType.BUILTIN,
            token_sids=frozenset({sid}),
            privileged=False,
        )
        for sid, name in (("S-1-1-0", "Everyone"), ("S-1-5-11", "Authenticated Users"))
    )
    snapshot = replace(
        snapshot,
        certificate_templates=(source, target),
        current_principal=administrator,
        principals=(administrator, *resolved_builtins),
    )

    assert len(ESC3Check().evaluate(snapshot)) == 1


def test_environment_path_can_exist_when_current_actor_lacks_target_enrollment() -> None:
    snapshot = _esc3_snapshot()
    source, target = snapshot.certificate_templates
    target_descriptor = (
        snapshot_factory(enrollment_sid=BUILTIN_USERS_SID)
        .certificate_templates[0]
        .security_descriptor
    )
    target = replace(target, security_descriptor=target_descriptor)
    shared_group = Principal(
        sid="S-1-5-21-111-222-333-2200",
        name="Shared Low Privilege Group",
        distinguished_name="CN=Shared,CN=Users,DC=example,DC=test",
        principal_type=PrincipalType.GROUP,
        token_sids=frozenset(
            {
                "S-1-5-21-111-222-333-2200",
                DOMAIN_USERS_SID,
                BUILTIN_USERS_SID,
            }
        ),
        privileged=False,
    )
    snapshot = replace(
        snapshot,
        certificate_templates=(source, target),
        principals=snapshot.principals + (shared_group,),
    )

    findings = ESCAnalyzer().run_check("ESC3", snapshot)

    assert len(findings) == 1
    assert findings[0].exploitability.value == "not_exploitable"
    assert "On Behalf Of Target" in findings[0].exploitability_reason


def test_fingerprint_is_stable_across_scans_and_specific_to_relationship() -> None:
    snapshot = _esc3_snapshot()
    first = ESC3Check().evaluate(snapshot)[0]
    second = ESC3Check().evaluate(replace(snapshot, scan_id="scan-0002"))[0]
    source, target = snapshot.certificate_templates
    changed_target = replace(target, stable_id="another-target-guid")
    changed_publications = tuple(
        replace(publication, template_id=changed_target.stable_id)
        if publication.template_id == target.stable_id
        else publication
        for publication in snapshot.publications
    )
    changed = ESC3Check().evaluate(
        replace(
            snapshot,
            certificate_templates=(source, changed_target),
            publications=changed_publications,
        )
    )[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id
    assert changed.fingerprint != first.fingerprint
