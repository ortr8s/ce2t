from ce2t.models import AccessControlEntry, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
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
