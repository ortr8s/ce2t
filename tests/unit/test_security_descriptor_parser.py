import pytest
from impacket.ldap import ldaptypes
from impacket.uuid import string_to_bin

from ce2t.enumeration.security_descriptor import parse_security_descriptor
from ce2t.exceptions import SecurityDescriptorParseError
from ce2t.models.constants import CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT


def _descriptor_bytes() -> bytes:
    descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR()
    descriptor["Revision"] = b"\x01"
    descriptor["Sbz1"] = b"\x00"
    descriptor["Control"] = 32772
    descriptor["OwnerSid"] = ldaptypes.LDAP_SID()
    descriptor["OwnerSid"].fromCanonical("S-1-5-32-544")
    descriptor["GroupSid"] = b""
    descriptor["Sacl"] = b""
    acl = ldaptypes.ACL()
    acl["AclRevision"] = 4
    acl["Sbz1"] = 0
    acl["Sbz2"] = 0
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE
    ace["AceFlags"] = 0
    body = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
    body["Mask"] = ldaptypes.ACCESS_MASK()
    body["Mask"]["Mask"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_CONTROL_ACCESS
    body["ObjectType"] = string_to_bin(CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT)
    body["InheritedObjectType"] = b""
    body["Sid"] = ldaptypes.LDAP_SID()
    body["Sid"].fromCanonical("S-1-5-11")
    body["Flags"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
    ace["Ace"] = body
    acl.aces = [ace]
    descriptor["Dacl"] = acl
    return descriptor.getData()


def test_impacket_descriptor_is_normalized_before_analysis() -> None:
    descriptor = parse_security_descriptor(_descriptor_bytes())
    assert descriptor.owner_sid == "S-1-5-32-544"
    assert descriptor.can_enroll(frozenset({"S-1-5-11"}))
    assert descriptor.dacl[0].object_type == CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT


def test_malformed_descriptor_is_a_typed_collection_error() -> None:
    with pytest.raises(SecurityDescriptorParseError):
        parse_security_descriptor(b"not-a-security-descriptor")


def test_inherit_only_enrollment_ace_does_not_apply_to_object():
    raw = ldaptypes.SR_SECURITY_DESCRIPTOR(data=_descriptor_bytes())
    raw["Dacl"]["Data"][0]["AceFlags"] = 0x18
    descriptor = parse_security_descriptor(raw.getData())
    assert descriptor.dacl[0].inherit_only
    assert descriptor.dacl[0].inherited
    assert not descriptor.can_enroll(frozenset({"S-1-5-11"}))


def test_unsupported_callback_ace_does_not_silently_disappear():
    raw = ldaptypes.SR_SECURITY_DESCRIPTOR(data=_descriptor_bytes())
    raw["Dacl"]["Data"][0]["AceType"] = 0x0B
    with pytest.raises(SecurityDescriptorParseError):
        parse_security_descriptor(raw.getData())


def test_null_dacl_and_empty_dacl_have_different_access():
    raw = ldaptypes.SR_SECURITY_DESCRIPTOR(data=_descriptor_bytes())
    raw["Dacl"] = b""
    null = parse_security_descriptor(raw.getData())
    assert null.null_dacl
    assert null.can_enroll(frozenset({"S-1-5-11"}))
    raw = ldaptypes.SR_SECURITY_DESCRIPTOR(data=_descriptor_bytes())
    raw["Dacl"].aces = []
    empty = parse_security_descriptor(raw.getData())
    assert not empty.null_dacl
    assert not empty.can_enroll(frozenset({"S-1-5-11"}))
