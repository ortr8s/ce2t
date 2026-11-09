"""Add one CA service ACE while preserving the existing descriptor's bytes."""
from __future__ import annotations

import struct

from impacket.ldap.ldaptypes import LDAP_SID

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.models.constants import CA_ACCESS_OFFICER


def grant_officer(data: bytes, sid: str) -> bytes:
    entries = parse_policy_acl(data)
    if entries is None:
        raise ValueError("A NULL DACL already grants access")
    offset = struct.unpack_from("<I", data, 16)[0]
    size, count = struct.unpack_from("<HH", data, offset + 2)
    cursor = offset + 8
    for _ in entries:
        cursor += struct.unpack_from("<H", data, cursor + 2)[0]
    trustee = LDAP_SID()
    trustee.fromCanonical(sid)
    raw_sid = trustee.getData()
    ace = struct.pack("<BBHI", 0, 0, 8 + len(raw_sid), CA_ACCESS_OFFICER) + raw_sid
    if size + len(ace) > 0xFFFF or count == 0xFFFF:
        raise ValueError("CA ACL is too large to extend")
    # Overlapping components cannot be safely shifted. Preserve owner, group, SACL,
    # control flags, existing ACE ordering and any ACL padding exactly as read.
    for position in (4, 8, 12):
        component = struct.unpack_from("<I", data, position)[0]
        if component and offset <= component < offset + size:
            raise ValueError("Overlapping security descriptor components")
    result = bytearray(data[:cursor] + ace + data[cursor:])
    struct.pack_into("<HH", result, offset + 2, size + len(ace), count + 1)
    for position in (4, 8, 12):
        component = struct.unpack_from("<I", data, position)[0]
        if component >= cursor:
            struct.pack_into("<I", result, position, component + len(ace))
    parse_policy_acl(bytes(result))
    return bytes(result)
