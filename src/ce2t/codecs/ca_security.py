"""CA service descriptor edits and conservative semantic comparison."""
from __future__ import annotations

import struct
from itertools import groupby

from impacket.ldap.ldaptypes import LDAP_SID

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.models.constants import CA_ACCESS_OFFICER


def same_security(left: bytes, right: bytes) -> bool:
    """Ignore layout and equivalent ACE splits/order, never allow/deny precedence.

    Only consecutive ACEs of the same type commute. Keeping those run boundaries
    avoids hiding access changes for tokens containing more than one SID. Compare
    all trustees and flags, not just the operator's effective rights; owner, group,
    control and SACL must also remain unchanged.
    """
    def key(data: bytes) -> tuple[object, ...]:
        entries = parse_policy_acl(data)
        owner, group, sacl, dacl = struct.unpack_from("<4I", data, 4)

        def sid(offset: int) -> bytes:
            return data[offset:offset + 8 + 4 * data[offset + 1]] if offset else b""

        sacl_bytes = (
            data[sacl:sacl + struct.unpack_from("<H", data, sacl + 2)[0]] if sacl else b""
        )
        runs = []
        for allow, run in groupby(entries or (), key=lambda ace: ace.allow):
            masks: dict[tuple[str, int], int] = {}
            for ace in run:
                trustee = (ace.sid, ace.flags)
                masks[trustee] = masks.get(trustee, 0) | ace.mask
            runs.append((allow, tuple(sorted(masks.items()))))
        # Preserve ACL revision/reserved fields, but ignore size/count and padding.
        acl_header = data[dacl:dacl + 2] + data[dacl + 6:dacl + 8] if dacl else b""
        return (data[:4], sid(owner), sid(group), sacl_bytes, acl_header,
                entries is None, tuple(runs))

    try:
        return key(left) == key(right)
    except (ValueError, struct.error, IndexError):
        return False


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
