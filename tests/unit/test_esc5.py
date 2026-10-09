from dataclasses import replace

import pytest
from conftest import DOMAIN_SID, DOMAIN_USERS_SID, snapshot_factory
from test_ca_policy import ace, descriptor

from ce2t.analysis.checks.esc5 import ESC5Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import (
    AccessControlEntry,
    ExploitabilityStatus,
    PKIObject,
    Principal,
    PrincipalType,
    SecurityDescriptor,
)
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_DS_CREATE_CHILD,
    ADS_RIGHT_DS_WRITE_PROP,
    AUTHENTICATED_USERS_SID,
    CA_ACCESS_ADMIN,
    CA_ACCESS_ENROLL,
    EVERYONE_SID,
    GENERIC_ALL,
    GENERIC_READ,
    GENERIC_WRITE,
    WRITE_DACL,
    WRITE_OWNER,
)

NTAUTH_DN = (
    "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,"
    "CN=Configuration,DC=example,DC=test"
)
SCOPED_CHILD_CLASS = "e5209ca2-3bba-11d2-90cc-00c04fd91ab1"
TEMPLATES_DN = (
    "CN=Certificate Templates,CN=Public Key Services,CN=Services,"
    "CN=Configuration,DC=example,DC=test"
)


def _principal(rid: int, name: str, kind=PrincipalType.GROUP, *, extra=(), **fields):
    sid = f"{DOMAIN_SID}-{rid}"
    return Principal(
        sid=sid,
        name=name,
        distinguished_name=f"CN={name},DC=example,DC=test",
        principal_type=kind,
        token_sids=frozenset({sid, EVERYONE_SID, AUTHENTICATED_USERS_SID, *extra}),
        privileged=fields.pop("privileged", False),
        **fields,
    )


def _snapshot(*aces, principals=(), owner=f"{DOMAIN_SID}-519", complete=True, **descriptor):
    snapshot = snapshot_factory(complete=complete)
    ntauth = PKIObject(
        stable_id="ntauth-guid",
        name="NTAuthCertificates",
        distinguished_name=NTAUTH_DN,
        object_class="certificationAuthority",
        security_descriptor=SecurityDescriptor(owner_sid=owner, dacl=tuple(aces), **descriptor),
    )
    return replace(
        snapshot, pki_objects=(ntauth,), principals=snapshot.principals + tuple(principals)
    )


def _allow(sid, mask, **options):
    return AccessControlEntry(principal_sid=sid, access_mask=mask, allow=True, **options)


def test_low_privileged_control_is_reported_and_current_actor_can_control() -> None:
    snapshot = _snapshot(_allow(DOMAIN_USERS_SID, GENERIC_ALL))

    raw = ESC5Check().evaluate(snapshot)
    findings = ESCAnalyzer().run_check("ESC5", snapshot)

    assert len(raw) == 1
    finding = findings[0]
    assert finding.affected_reference == NTAUTH_DN
    assert finding.severity == "high"
    assert any(
        "Domain Users" in item.observed_value and "GenericAll" in item.observed_value
        for item in finding.evidence
    )
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "GenericAll" in finding.exploitability_reason
    assert "not attempted" in finding.exploitability_reason


@pytest.mark.parametrize(
    ("mask", "right"),
    [
        (WRITE_DACL, "WriteDacl"),
        (WRITE_OWNER, "WriteOwner"),
        (GENERIC_WRITE, "GenericWrite"),
        (ADS_RIGHT_DS_WRITE_PROP, "WriteProperty (all properties)"),
        (ADS_RIGHT_DS_CREATE_CHILD, "CreateChild (all child classes)"),
    ],
)
def test_each_control_right_is_reported(mask, right) -> None:
    finding = ESC5Check().evaluate(_snapshot(_allow(DOMAIN_USERS_SID, mask)))[0]

    assert right in finding.evidence[0].observed_value


@pytest.mark.parametrize(
    "ace",
    [
        _allow(AUTHENTICATED_USERS_SID, GENERIC_READ),
        _allow(AUTHENTICATED_USERS_SID, ADS_RIGHT_DS_CONTROL_ACCESS),
        _allow(DOMAIN_USERS_SID, GENERIC_ALL, inherit_only=True),
        # Class-scoped CreateChild is not expanded without schema class resolution.
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD, object_type=SCOPED_CHILD_CLASS),
    ],
)
def test_read_scoped_and_inherit_only_grants_are_not_reported(ace) -> None:
    assert ESC5Check().evaluate(_snapshot(ace)) == []


def test_deny_before_allow_blocks_control() -> None:
    deny = AccessControlEntry(principal_sid=DOMAIN_USERS_SID, access_mask=WRITE_DACL, allow=False)

    assert ESC5Check().evaluate(_snapshot(deny, _allow(DOMAIN_USERS_SID, WRITE_DACL))) == []


def test_privileged_owner_and_admin_grants_are_not_reported() -> None:
    admins = _principal(512, "Domain Admins", privileged=True)

    snapshot = _snapshot(_allow(admins.sid, GENERIC_ALL), principals=(admins,))

    assert ESC5Check().evaluate(snapshot) == []


def test_cert_publishers_and_ca_computer_accounts_are_expected_pki_writers() -> None:
    publishers = _principal(517, "Cert Publishers")
    ca_member = _principal(
        1201, "CA01$", PrincipalType.COMPUTER, extra=(publishers.sid,), sam_account_name="CA01$"
    )
    ca_not_member = _principal(
        1202, "ca01$", PrincipalType.COMPUTER, sam_account_name="ca01$"
    )
    snapshot = _snapshot(
        *(_allow(item.sid, GENERIC_ALL) for item in (publishers, ca_member, ca_not_member)),
        principals=(publishers, ca_member, ca_not_member),
    )

    assert ESC5Check().evaluate(snapshot) == []


def test_other_computer_accounts_are_reported() -> None:
    workstation = _principal(1300, "WS01$", PrincipalType.COMPUTER, sam_account_name="WS01$")
    snapshot = _snapshot(_allow(workstation.sid, WRITE_DACL), principals=(workstation,))

    assert len(ESC5Check().evaluate(snapshot)) == 1


def test_actor_without_control_is_not_exploitable() -> None:
    other = _principal(2200, "PKI Helpers")
    snapshot = _snapshot(_allow(other.sid, WRITE_OWNER), principals=(other,))

    finding = ESCAnalyzer().run_check("ESC5", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "no confirmed control" in finding.exploitability_reason


def test_incomplete_snapshot_is_unknown() -> None:
    snapshot = _snapshot(_allow(DOMAIN_USERS_SID, WRITE_DACL), complete=False)

    finding = ESCAnalyzer().run_check("ESC5", snapshot)[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN


def test_legacy_acl_evidence_without_inheritance_metadata_is_skipped() -> None:
    snapshot = _snapshot(_allow(DOMAIN_USERS_SID, GENERIC_ALL), access_evidence_complete=False)

    assert ESC5Check().evaluate(snapshot) == []


def test_ca_enrollment_object_acl_is_covered() -> None:
    snapshot = snapshot_factory()
    authority = replace(
        snapshot.certificate_authorities[0],
        security_descriptor=SecurityDescriptor(
            owner_sid=f"{DOMAIN_SID}-519", dacl=(_allow(DOMAIN_USERS_SID, WRITE_DACL),)
        ),
    )
    snapshot = replace(snapshot, certificate_authorities=(authority,))

    findings = ESCAnalyzer().run_check("ESC5", snapshot)

    assert [finding.affected_reference for finding in findings] == [authority.distinguished_name]
    assert any(item.observed_value == "pKIEnrollmentService" for item in findings[0].evidence)
    assert findings[0].exploitability is ExploitabilityStatus.EXPLOITABLE


def test_fingerprint_is_stable_across_scans() -> None:
    snapshot = _snapshot(_allow(DOMAIN_USERS_SID, WRITE_DACL))

    first = ESC5Check().evaluate(snapshot)[0]
    second = ESC5Check().evaluate(replace(snapshot, scan_id="scan-0002"))[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id


def _templates_container(*aces, ca_dacl=None, ca_security=None):
    snapshot = snapshot_factory()
    container = PKIObject(
        stable_id="templates-container-guid",
        name="Certificate Templates",
        distinguished_name=TEMPLATES_DN,
        object_class="container",
        security_descriptor=SecurityDescriptor(owner_sid=f"{DOMAIN_SID}-519", dacl=tuple(aces)),
    )
    authority = snapshot.certificate_authorities[0]
    if ca_dacl is not None:
        authority = replace(
            authority,
            security_descriptor=SecurityDescriptor(
                owner_sid=f"{DOMAIN_SID}-519", dacl=tuple(ca_dacl)
            ),
        )
    if ca_security is not None:
        authority = replace(authority, service_policy=CAServicePolicy(security=ca_security))
    return replace(snapshot, pki_objects=(container,), certificate_authorities=(authority,))


def _finding_for(snapshot, reference):
    return next(
        finding
        for finding in ESCAnalyzer().run_check("ESC5", snapshot)
        if finding.affected_reference == reference
    )


def test_template_creation_without_publication_evidence_is_a_precondition() -> None:
    snapshot = _templates_container(_allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD))

    finding = _finding_for(snapshot, TEMPLATES_DN)

    assert finding.severity == "medium"
    assert finding.title.startswith("ESC5 (precondition)")
    assert "publication rights unresolved on TEST-CA" in finding.evidence[0].observed_value
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "could not be established on TEST-CA" in finding.exploitability_reason


def test_template_creation_with_ca_object_write_escalates() -> None:
    snapshot = _templates_container(
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD),
        ca_dacl=(_allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_WRITE_PROP),),
    )

    finding = _finding_for(snapshot, TEMPLATES_DN)

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "CreateChild + publish via TEST-CA CA object" in finding.exploitability_reason


def test_template_creation_with_manage_ca_escalates() -> None:
    snapshot = _templates_container(
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD),
        ca_dacl=(),
        ca_security=descriptor(ace(mask=CA_ACCESS_ADMIN)),
    )

    finding = _finding_for(snapshot, TEMPLATES_DN)

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "TEST-CA ManageCA" in finding.exploitability_reason


def test_template_creation_without_any_publishing_primitive_is_not_exploitable() -> None:
    snapshot = _templates_container(
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD),
        ca_dacl=(),
        ca_security=descriptor(ace(mask=CA_ACCESS_ENROLL)),
    )

    finding = _finding_for(snapshot, TEMPLATES_DN)

    assert finding.severity == "medium"
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "cannot publish them" in finding.exploitability_reason


@pytest.mark.parametrize("mask", [GENERIC_WRITE, ADS_RIGHT_DS_WRITE_PROP])
def test_property_writes_on_a_plain_container_are_a_precondition(mask) -> None:
    finding = _finding_for(_templates_container(_allow(DOMAIN_USERS_SID, mask)), TEMPLATES_DN)

    assert finding.severity == "medium"
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "precondition, not an escalation path" in finding.exploitability_reason


@pytest.mark.parametrize("mask", [WRITE_DACL, WRITE_OWNER, GENERIC_ALL])
def test_full_control_of_a_container_escalates(mask) -> None:
    finding = _finding_for(_templates_container(_allow(DOMAIN_USERS_SID, mask)), TEMPLATES_DN)

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE


def test_property_writes_on_ntauth_escalate_but_create_child_does_not() -> None:
    write = ESCAnalyzer().run_check("ESC5", _snapshot(_allow(DOMAIN_USERS_SID, GENERIC_WRITE)))[0]
    create = ESCAnalyzer().run_check(
        "ESC5", _snapshot(_allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD))
    )[0]

    assert (write.severity, write.exploitability) == ("high", ExploitabilityStatus.EXPLOITABLE)
    assert (create.severity, create.exploitability) == (
        "medium",
        ExploitabilityStatus.NOT_EXPLOITABLE,
    )


CERTIFICATE_TEMPLATES_ATTRIBUTE = "2a39c5b1-8960-11d1-aebc-0000f80367c1"


def _lab_ca_dacl():
    """The EXAMPLE-CA enrollment-object DACL from a lab dacledit read (RIDs preserved)."""
    actor = f"{DOMAIN_SID}-1105"
    return (
        _allow(actor, ADS_RIGHT_DS_WRITE_PROP, object_type=CERTIFICATE_TEMPLATES_ATTRIBUTE),
        _allow(AUTHENTICATED_USERS_SID, ADS_RIGHT_DS_CONTROL_ACCESS,
               object_type="0e10c968-78fb-11d2-90d4-00c04f79dc55"),
        _allow(actor, 0x20014),
        _allow(f"{DOMAIN_SID}-519", 0xF00FF),
        _allow(f"{DOMAIN_SID}-1103", 0xF00FF),
        _allow(AUTHENTICATED_USERS_SID, 0x20094),
        _allow(f"{DOMAIN_SID}-519", 0xF01FF, inherited=True),
        _allow(f"{DOMAIN_SID}-512", 0xF01BD, inherited=True),
    )


def _lab_snapshot(*container_aces):
    # Default CA service ACL: CA-local Administrators hold ManageCA, so ManageCA stays unresolved.
    return _templates_container(
        *container_aces,
        ca_dacl=_lab_ca_dacl(),
        ca_security=descriptor(ace(sid="S-1-5-32-544", mask=CA_ACCESS_ADMIN), ace()),
    )


def test_attribute_scoped_certificate_templates_write_is_a_publishing_primitive() -> None:
    snapshot = _lab_snapshot()
    ca_dn = snapshot.certificate_authorities[0].distinguished_name

    finding = _finding_for(snapshot, ca_dn)

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "certificateTemplates" in finding.exploitability_reason


def test_template_creation_publishes_through_scoped_certificate_templates_write() -> None:
    snapshot = _lab_snapshot(_allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD))

    finding = _finding_for(snapshot, TEMPLATES_DN)

    assert finding.severity == "high"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "publish via TEST-CA CA object" in finding.exploitability_reason


def test_unmatched_scoped_deny_prevents_confirming_the_scoped_write() -> None:
    deny = AccessControlEntry(
        principal_sid=DOMAIN_USERS_SID,
        access_mask=ADS_RIGHT_DS_WRITE_PROP,
        allow=False,
        object_type="00000000-0000-0000-0000-000000000001",
    )
    snapshot = _templates_container(
        ca_dacl=(deny, *_lab_ca_dacl()),
        ca_security=descriptor(ace(sid="S-1-5-32-544", mask=CA_ACCESS_ADMIN), ace()),
    )

    assert ESCAnalyzer().run_check("ESC5", snapshot) == []


TEMPLATE_CLASS = "e5209ca2-3bba-11d2-90cc-00c04fd91ab1"


def _dangling_snapshot(*container_aces, complete=True):
    """CA publishes 'DanglingCert', which has no template object; no CA write or ManageCA."""
    snapshot = _templates_container(
        *container_aces, ca_dacl=(), ca_security=descriptor(ace(mask=CA_ACCESS_ENROLL))
    )
    authority = replace(
        snapshot.certificate_authorities[0], published_template_names=("ESC1", "DanglingCert")
    )
    return replace(
        snapshot,
        certificate_authorities=(authority,),
        complete=complete,
        collection_errors=() if complete else ("Template search incomplete",),
    )


@pytest.mark.parametrize(
    ("ace_options", "right"),
    [
        ({}, "CreateChild (all child classes)"),
        ({"object_type": TEMPLATE_CLASS}, "CreateChild (pKICertificateTemplate)"),
    ],
)
def test_dangling_publication_lets_template_creation_escalate(ace_options, right) -> None:
    snapshot = _dangling_snapshot(
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD, **ace_options)
    )

    finding = _finding_for(snapshot, TEMPLATES_DN)

    assert finding.severity == "high"
    assert right in finding.evidence[0].observed_value
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "TEST-CA dangling publication (DanglingCert)" in finding.exploitability_reason
    dangling = next(
        item for item in finding.evidence if item.attribute_name.endswith("(dangling publications)")
    )
    assert dangling.observed_value == "TEST-CA: DanglingCert"
    assert "hidden from the scanning account" in dangling.explanation


def test_template_class_creation_without_dangling_name_cannot_publish() -> None:
    snapshot = _templates_container(
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD, object_type=TEMPLATE_CLASS),
        ca_dacl=(),
        ca_security=descriptor(ace(mask=CA_ACCESS_ENROLL)),
    )

    finding = _finding_for(snapshot, TEMPLATES_DN)

    assert finding.severity == "medium"
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "cannot publish them" in finding.exploitability_reason


def test_creating_other_classes_in_the_templates_container_is_not_template_creation() -> None:
    other_class = "00000000-0000-0000-0000-000000000002"
    snapshot = _dangling_snapshot(
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD, object_type=other_class)
    )

    assert ESC5Check().evaluate(snapshot) == []


def test_dangling_names_from_an_incomplete_scan_stay_unresolved() -> None:
    snapshot = _dangling_snapshot(
        _allow(DOMAIN_USERS_SID, ADS_RIGHT_DS_CREATE_CHILD), complete=False
    )

    finding = ESC5Check().evaluate(snapshot)[0]

    assert finding.severity == "medium"
    assert "publication rights unresolved on TEST-CA" in finding.evidence[0].observed_value
