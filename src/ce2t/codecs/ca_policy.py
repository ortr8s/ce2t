from __future__ import annotations

import struct
from dataclasses import dataclass

from ce2t.models.constants import SE_DACL_PRESENT, SE_SELF_RELATIVE


@dataclass(frozen=True, slots=True)
class PolicyACE:
    sid: str
    allow: bool
    mask: int
    flags: int
    subjects: tuple[str, ...] = ()
    template: str = ""


def _sid(data: bytes, offset: int) -> tuple[str, int]:
    if offset < 0 or offset + 8 > len(data):
        raise ValueError("Truncated SID")
    revision, count = data[offset : offset + 2]
    end = offset + 8 + 4 * count
    if revision != 1 or count > 15 or end > len(data):
        raise ValueError("Invalid SID")
    authority = int.from_bytes(data[offset + 2 : offset + 8], "big")
    values = struct.unpack_from(f"<{count}I", data, offset + 8)
    return f"S-1-{authority}" + "".join(f"-{item}" for item in values), end


def descriptor_size(data: bytes) -> int:
    if len(data) < 20 or data[0] != 1:
        raise ValueError("Invalid security descriptor")
    control = struct.unpack_from("<H", data, 2)[0]
    if not control & SE_SELF_RELATIVE:
        raise ValueError("Descriptor is not self-relative")
    owner, group, sacl, dacl = struct.unpack_from("<4I", data, 4)
    end = 20
    for offset in (owner, group):
        if offset:
            if offset < 20:
                raise ValueError("Invalid SID offset")
            end = max(end, _sid(data, offset)[1])
    for offset in (sacl, dacl):
        if offset:
            if offset < 20 or offset + 8 > len(data):
                raise ValueError("Invalid ACL offset")
            size = struct.unpack_from("<H", data, offset + 2)[0]
            if size < 8 or offset + size > len(data):
                raise ValueError("Truncated ACL")
            end = max(end, offset + size)
    return end


def unpack_agent_rights(data: bytes, officers_enabled: bool) -> tuple[bool, bytes | None]:
    offset = descriptor_size(data) if officers_enabled else 0
    if len(data) < offset + 4:
        # Legacy servers without an EA flag are not evidence of unrestricted EAs.
        raise ValueError("Enrollment-agent enable flag unavailable")
    enabled = struct.unpack_from("<I", data, offset)[0] != 0
    rest = data[offset + 4 :]
    if not enabled:
        if rest:
            raise ValueError("Unexpected disabled policy payload")
        return False, None
    if descriptor_size(rest) != len(rest):
        raise ValueError("Invalid enrollment-agent descriptor length")
    return True, rest


def parse_policy_acl(data: bytes, *, agents: bool = False) -> tuple[PolicyACE, ...] | None:
    if descriptor_size(data) != len(data):
        raise ValueError("Unexpected descriptor trailing data")
    control = struct.unpack_from("<H", data, 2)[0]
    offset = struct.unpack_from("<I", data, 16)[0]
    if not control & SE_DACL_PRESENT or not offset:
        return None  # NULL DACL, distinct from a present empty ACL.
    revision, _, size, count, _ = struct.unpack_from("<BBHHH", data, offset)
    if revision not in (2, 4):
        raise ValueError("Unsupported ACL revision")
    limit = offset + size
    cursor = offset + 8
    result: list[PolicyACE] = []
    for _ in range(count):
        if cursor + 8 > limit:
            raise ValueError("Truncated ACE")
        kind, flags, size, mask = struct.unpack_from("<BBHI", data, cursor)
        end = cursor + size
        if size < 16 or end > limit or size % 4:
            raise ValueError("Invalid ACE size")
        ace = data[cursor:end]
        sid, tail = _sid(ace, 8)
        if kind not in ((9, 10) if agents else (0, 1)):
            raise ValueError("Unsupported CA ACE type")
        subjects: list[str] = []
        template = ""
        if agents:
            if mask != 0x10000 or tail + 4 > len(ace):
                raise ValueError("Invalid enrollment-agent ACE")
            subject_count = struct.unpack_from("<I", ace, tail)[0]
            tail += 4
            if subject_count > (len(ace) - tail) // 8:
                raise ValueError("Invalid subject SID count")
            for _ in range(subject_count):
                subject, tail = _sid(ace, tail)
                subjects.append(subject)
            raw_name = ace[tail:]
            if len(raw_name) % 2:
                raise ValueError("Invalid template encoding")
            text = raw_name.decode("utf-16-le")
            template, separator, padding = text.partition("\0")
            if not separator or padding.strip("\0"):
                raise ValueError("Unterminated template name")
        elif tail != len(ace):
            raise ValueError("Unexpected CA ACE data")
        result.append(PolicyACE(sid, kind in (0, 9), mask, flags, tuple(subjects), template))
        cursor = end
    if any(data[cursor:limit]):
        raise ValueError("Unexpected ACL trailing data")
    return tuple(result)
