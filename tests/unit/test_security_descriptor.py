from ce2t.models import AccessControlEntry, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_DS_WRITE_PROP,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
    GENERIC_ALL,
    GENERIC_WRITE,
    OWNER_RIGHTS_SID,
    READ_CONTROL,
    WRITE_DACL,
)


def _ace(*, allow: bool, object_type: str | None = CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT):
    return AccessControlEntry(
        principal_sid="S-1-5-11",
        access_mask=ADS_RIGHT_DS_CONTROL_ACCESS,
        allow=allow,
        object_type=object_type,
    )


def test_canonical_deny_prevents_enrollment() -> None:
    descriptor = SecurityDescriptor(owner_sid=None, dacl=(_ace(allow=False), _ace(allow=True)))
    assert not descriptor.can_enroll(frozenset({"S-1-5-11"}))


def test_first_canonical_allow_grants_enrollment() -> None:
    descriptor = SecurityDescriptor(owner_sid=None, dacl=(_ace(allow=True), _ace(allow=False)))
    assert descriptor.can_enroll(frozenset({"S-1-5-11"}))


def test_unrelated_extended_right_does_not_grant_enrollment() -> None:
    descriptor = SecurityDescriptor(
        owner_sid=None,
        dacl=(_ace(allow=True, object_type="00000000-0000-0000-0000-000000000001"),),
    )
    assert not descriptor.can_enroll(frozenset({"S-1-5-11"}))


def test_specific_deny_is_not_bypassed_by_generic_write():
    descriptor = SecurityDescriptor(
        None,
        (
            AccessControlEntry("S-1-5-11", ADS_RIGHT_DS_WRITE_PROP, False),
            AccessControlEntry("S-1-5-11", GENERIC_WRITE, True),
        ),
    )
    assert not descriptor.has_access(frozenset({"S-1-5-11"}), GENERIC_WRITE)


def test_deny_write_dacl_is_not_bypassed_by_generic_all():
    descriptor = SecurityDescriptor(
        None,
        (
            AccessControlEntry("S-1-5-11", WRITE_DACL, False),
            AccessControlEntry("S-1-5-11", GENERIC_ALL, True),
        ),
    )
    assert not descriptor.has_access(frozenset({"S-1-5-11"}), GENERIC_ALL)
    assert not descriptor.has_access(frozenset({"S-1-5-11"}), WRITE_DACL)


def test_owner_rights_read_only_override_removes_implicit_write_dacl():
    descriptor = SecurityDescriptor(
        "S-1-5-11", (AccessControlEntry(OWNER_RIGHTS_SID, READ_CONTROL, True),)
    )
    assert not descriptor.has_access(frozenset({"S-1-5-11"}), WRITE_DACL)


def test_inherit_only_owner_rights_does_not_override_current_owner():
    descriptor = SecurityDescriptor(
        "S-1-5-11", (AccessControlEntry(OWNER_RIGHTS_SID, WRITE_DACL, False, inherit_only=True),)
    )
    assert descriptor.has_access(frozenset({"S-1-5-11"}), WRITE_DACL)


def test_scoped_deny_prevents_claiming_all_properties_writable():
    guid = "00000000-0000-0000-0000-000000000001"
    descriptor = SecurityDescriptor(
        None,
        (
            AccessControlEntry("S-1-5-11", ADS_RIGHT_DS_WRITE_PROP, False, object_type=guid),
            AccessControlEntry("S-1-5-11", ADS_RIGHT_DS_WRITE_PROP, True),
        ),
    )
    assert not descriptor.has_access(frozenset({"S-1-5-11"}), ADS_RIGHT_DS_WRITE_PROP)
    assert not descriptor.has_access(
        frozenset({"S-1-5-11"}), ADS_RIGHT_DS_WRITE_PROP, object_type=guid
    )
