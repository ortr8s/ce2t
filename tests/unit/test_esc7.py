from dataclasses import replace

import pytest
from conftest import DOMAIN_SID, USER_SID, snapshot_factory
from test_ca_policy import ace, descriptor

from ce2t.analysis.checks.esc7 import ESC7Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.application.ca_assessment import CAAssessmentCollector
from ce2t.models import ExploitabilityStatus, Principal, PrincipalType
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    BUILTIN_USERS_SID,
    CA_ACCESS_ADMIN,
    CA_ACCESS_OFFICER,
    PEND_ALL_REQUESTS,
)

OTHER_SID = f"{DOMAIN_SID}-2001"
ENROLL = ace()  # Domain Users: Enroll on the CA service.


def _grant(mask, sid=USER_SID):
    return ace(sid, mask=mask)


def _snapshot(*aces, officer_restrictions=False, collected=True, **factory):
    snapshot = snapshot_factory(**factory)
    policy = CAServicePolicy(
        security=descriptor(*(aces or (ENROLL, _grant(CA_ACCESS_ADMIN)))),
        officer_restrictions_enabled=officer_restrictions,
        field_sources=(("security", "MS-CSRA"),),
    )
    authority = replace(
        snapshot.certificate_authorities[0], service_policy=policy if collected else None
    )
    other = Principal(
        sid=OTHER_SID,
        name="helpdesk@example.test",
        distinguished_name="CN=Helpdesk,CN=Users,DC=example,DC=test",
        principal_type=PrincipalType.USER,
        token_sids=frozenset({OTHER_SID, f"{DOMAIN_SID}-513", "S-1-5-11", "S-1-1-0"}),
        privileged=False,
    )
    return replace(
        snapshot,
        certificate_authorities=(authority,),
        principals=(*snapshot.principals, other),
    )


def test_manage_ca_holder_is_exploitable_through_published_template() -> None:
    snapshot = _snapshot()

    raw = ESC7Check().evaluate(snapshot)
    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert raw[0].exploitability is ExploitabilityStatus.UNKNOWN
    assert finding.severity == "high"
    assert not finding.title.startswith("ESC7 (precondition)")
    assert finding.affected_object == "TEST-CA"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "issue its own denied request for ESC1" in finding.exploitability_reason
    assert finding.evidence[0].observed_value == (
        f"operator@example.test ({USER_SID}): ManageCA; source=MS-CSRA"
    )
    assert finding.evidence[-1].observed_value == "ESC1"


def test_manage_ca_can_publish_an_unpublished_template() -> None:
    finding = ESCAnalyzer().run_check("ESC7", _snapshot(published=False))[0]

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "publish one of ESC1" in finding.exploitability_reason


def test_manage_ca_without_any_requester_subject_template_is_unknown() -> None:
    finding = ESCAnalyzer().run_check("ESC7", _snapshot(name_flags=0))[0]

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "no requester-subject" in finding.exploitability_reason


@pytest.mark.parametrize(
    "factory",
    [
        {},
        # A certificate manager issues denied or pending requests, so neither the template
        # enrollment ACL nor manager approval stands in the way.
        {"enrollment_flags": PEND_ALL_REQUESTS},
        {"enrollment_sid": BUILTIN_USERS_SID},
        {"eku_oids": ()},
    ],
)
def test_certificate_manager_is_exploitable_through_requester_subject_template(factory) -> None:
    snapshot = _snapshot(ENROLL, _grant(CA_ACCESS_OFFICER), **factory)

    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "ManageCertificates" in finding.exploitability_reason
    assert finding.evidence[0].observed_value.endswith(": ManageCertificates; source=MS-CSRA")


@pytest.mark.parametrize(
    "factory",
    [
        {"name_flags": 0},
        {"signatures": 1},
        {"eku_oids": ("1.3.6.1.5.5.7.3.1",)},
        {"published": False},
    ],
)
def test_certificate_manager_without_issuable_template_is_a_precondition(factory) -> None:
    snapshot = _snapshot(ENROLL, _grant(CA_ACCESS_OFFICER), **factory)

    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert finding.title.startswith("ESC7 (precondition)")
    assert finding.severity == "medium"
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert finding.evidence[-1].observed_value == "<none>"


def test_certificate_manager_denied_ca_enrollment_is_not_exploitable() -> None:
    snapshot = _snapshot(ace(allow=False), _grant(CA_ACCESS_OFFICER))

    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "denies enrollment" in finding.exploitability_reason


def test_environment_exposure_is_distinct_from_current_actor() -> None:
    snapshot = _snapshot(ENROLL, _grant(CA_ACCESS_ADMIN, OTHER_SID))

    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert finding.severity == "high"
    assert "helpdesk@example.test" in finding.evidence[0].observed_value
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "neither ManageCA nor ManageCertificates" in finding.exploitability_reason


def test_grant_to_broad_group_reaches_every_authenticated_actor() -> None:
    snapshot = _snapshot(ENROLL, _grant(CA_ACCESS_ADMIN, AUTHENTICATED_USERS_SID))

    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert any("Authenticated Users" in item.observed_value for item in finding.evidence)
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE


def test_grant_after_unresolvable_administrators_ace_is_detected() -> None:
    administrators = ace("S-1-5-32-544", mask=CA_ACCESS_ADMIN | CA_ACCESS_OFFICER)
    snapshot = _snapshot(administrators, ENROLL, _grant(CA_ACCESS_ADMIN))

    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE


@pytest.mark.parametrize(
    ("snapshot", "reason"),
    [
        (
            _snapshot(ENROLL, _grant(CA_ACCESS_OFFICER), officer_restrictions=None),
            "could not be established",
        ),
        (
            _snapshot(ENROLL, _grant(CA_ACCESS_OFFICER), officer_restrictions=True),
            "were not evaluated",
        ),
        (
            _snapshot(
                ENROLL,
                _grant(CA_ACCESS_ADMIN, OTHER_SID),
                ace("S-1-5-32-555", mask=CA_ACCESS_ADMIN),
            ),
            "could not be established",
        ),
        (_snapshot(complete=False), "incomplete"),
    ],
)
def test_missing_evidence_is_unknown_not_safe(snapshot, reason) -> None:
    finding = ESCAnalyzer().run_check("ESC7", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert reason in finding.exploitability_reason


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(ENROLL),
        _snapshot(ENROLL, _grant(CA_ACCESS_ADMIN | CA_ACCESS_OFFICER, f"{DOMAIN_SID}-512")),
        _snapshot(ace(USER_SID, allow=False, mask=CA_ACCESS_ADMIN), _grant(CA_ACCESS_ADMIN)),
        _snapshot(ENROLL, ace("S-1-5-32-555", mask=CA_ACCESS_ADMIN)),
        _snapshot(collected=False),
    ],
)
def test_no_confirmed_low_privileged_management_right_produces_no_finding(snapshot) -> None:
    assert ESC7Check().evaluate(snapshot) == []


def test_policy_without_security_produces_no_finding() -> None:
    snapshot = _snapshot()
    authority = snapshot.certificate_authorities[0]
    policy = replace(authority.service_policy, security=None)
    snapshot = replace(
        snapshot, certificate_authorities=(replace(authority, service_policy=policy),)
    )

    assert ESC7Check().evaluate(snapshot) == []


def test_ca_service_trustees_are_resolved_into_principals(monkeypatch) -> None:
    snapshot = _snapshot(ENROLL, _grant(CA_ACCESS_ADMIN, f"{DOMAIN_SID}-3001"))
    group = Principal(
        sid=f"{DOMAIN_SID}-3001",
        name="PKI Helpers",
        distinguished_name="CN=PKI Helpers,CN=Users,DC=example,DC=test",
        principal_type=PrincipalType.GROUP,
        token_sids=frozenset({f"{DOMAIN_SID}-3001"}),
        privileged=False,
    )
    requested = []

    def resolve_many(self, sids):
        requested.append(sids)
        return (group,), ()

    monkeypatch.setattr(
        "ce2t.application.ca_assessment.PrincipalResolver.resolve_many", resolve_many
    )
    assert ESC7Check().evaluate(snapshot) == []

    enriched = CAAssessmentCollector._resolve_ca_trustees(snapshot, None)
    finding = ESC7Check().evaluate(enriched)[0]

    # Already-known trustees (here the actor) are not looked up again.
    assert requested == [{f"{DOMAIN_SID}-513", f"{DOMAIN_SID}-3001"}]
    assert "PKI Helpers" in finding.evidence[0].observed_value
    assert enriched.complete


def test_unresolvable_ca_service_trustee_marks_snapshot_incomplete(monkeypatch) -> None:
    snapshot = _snapshot()
    monkeypatch.setattr(
        "ce2t.application.ca_assessment.PrincipalResolver.resolve_many",
        lambda self, sids: ((), ("Principal SID could not be resolved: x",)),
    )

    enriched = CAAssessmentCollector._resolve_ca_trustees(snapshot, None)

    assert not enriched.complete
    assert enriched.collection_errors == ("Principal SID could not be resolved: x",)


def test_related_carries_each_issuable_requester_subject_template() -> None:
    from ce2t.models import ReferenceRole

    finding = ESCAnalyzer().run_check("ESC7", _snapshot())[0]

    # One path per issuable template: the certificate manager and the CA it issues from.
    assert len(finding.related) == 1
    path = finding.related[0]
    template = path.first(ReferenceRole.TEMPLATE)
    authority = path.first(ReferenceRole.ISSUING_CA)
    assert (template.name, template.stable_id) == ("ESC1", "template-guid")
    assert (authority.name, authority.stable_id) == ("TEST-CA", "ca-guid")


def test_related_is_empty_without_an_issuable_template() -> None:
    # ManageCA with no published requester-subject template: nothing to bind an issue to.
    finding = ESCAnalyzer().run_check("ESC7", _snapshot(name_flags=0))[0]

    assert finding.related == ()
