from __future__ import annotations

from impacket.ldap.ldaptypes import (
    ACCESS_ALLOWED_ACE,
    ACCESS_ALLOWED_OBJECT_ACE,
    ACCESS_DENIED_ACE,
    ACCESS_DENIED_OBJECT_ACE,
    SR_SECURITY_DESCRIPTOR,
)
from impacket.uuid import bin_to_string

from ce2t.exceptions import SecurityDescriptorParseError
from ce2t.models.constants import INHERIT_ONLY_ACE, INHERITED_ACE
from ce2t.models.security_descriptor import AccessControlEntry, SecurityDescriptor


def parse_security_descriptor(data: bytes) -> SecurityDescriptor:
    try:
        return _parse_security_descriptor(data)
    except Exception as exc:  # parser boundary for untrusted protocol bytes
        raise SecurityDescriptorParseError(
            f"Invalid security descriptor ({exc.__class__.__name__})"
        ) from exc


def _parse_security_descriptor(data: bytes) -> SecurityDescriptor:
    parsed = SR_SECURITY_DESCRIPTOR(data=data)
    owner = parsed["OwnerSid"]
    owner_sid = owner.formatCanonical() if owner else None
    dacl = parsed["Dacl"]
    if not dacl:
        return SecurityDescriptor(owner_sid=owner_sid, dacl=(), null_dacl=True)

    entries: list[AccessControlEntry] = []
    allowed_types = {ACCESS_ALLOWED_ACE.ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE}
    denied_types = {ACCESS_DENIED_ACE.ACE_TYPE, ACCESS_DENIED_OBJECT_ACE.ACE_TYPE}
    object_types = {ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE, ACCESS_DENIED_OBJECT_ACE.ACE_TYPE}
    for ace in dacl["Data"]:
        ace_type = int(ace["AceType"])
        if ace_type not in allowed_types | denied_types:
            raise SecurityDescriptorParseError(f"Unsupported DACL ACE type: {ace_type}")
        body = ace["Ace"]
        object_type: str | None = None
        if ace_type in object_types and body.hasFlag(
            ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
        ):
            object_type = bin_to_string(body["ObjectType"]).lower()
        entries.append(
            AccessControlEntry(
                principal_sid=body["Sid"].formatCanonical(),
                access_mask=int(body["Mask"]["Mask"]),
                allow=ace_type in allowed_types,
                object_type=object_type,
                inherited=bool(int(ace["AceFlags"]) & INHERITED_ACE),
                inherit_only=bool(int(ace["AceFlags"]) & INHERIT_ONLY_ACE),
            )
        )
    return SecurityDescriptor(owner_sid=owner_sid, dacl=tuple(entries))
