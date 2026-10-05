"""Bounded MS-DTYP / MS-CSRA 2.2.1.11 descriptor decoding.

CA access masks are NOT directory-service access masks. Callback ACE payloads
are specific to enrollment agents, not arbitrary conditional Windows ACEs.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass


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
    if not control & 0x8000:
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
    if not control & 4 or not offset:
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


def ca_enrollment_access(data: bytes, token: frozenset[str]) -> bool | None:
    entries = parse_policy_acl(data)
    if entries is None:
        return True
    uncertain = False
    for ace in entries:
        if ace.flags & 8:
            continue
        # Generic mappings and host-local group memberships are not guessed.
        if ace.mask & 0xF0000000:
            uncertain = True
        if not ace.mask & 0x200:
            continue
        if ace.sid in token:
            return None if uncertain else ace.allow
        if _unresolved_membership(ace.sid, token):
            uncertain = True
    return None if uncertain else False


def agent_access(
    data: bytes,
    agent_token: frozenset[str],
    subject_token: frozenset[str],
    template: str,
) -> bool | None:
    entries = parse_policy_acl(data, agents=True)
    if entries is None:
        return True
    uncertain = False
    for ace in entries:
        if ace.flags & 8:
            continue
        if ace.template and ace.template.casefold() != template.casefold():
            continue
        if not ace.subjects:  # Do not invent semantics for an undocumented empty SID array.
            uncertain = True
            continue
        if ace.sid in agent_token and set(ace.subjects) & subject_token:
            return None if uncertain else ace.allow
        if _unresolved_membership(ace.sid, agent_token) or any(
            _unresolved_membership(sid, subject_token) for sid in ace.subjects
        ):
            uncertain = True
    return None if uncertain else False


def agent_template_access(
    data: bytes, agent_token: frozenset[str], template: str
) -> bool | None:
    """Evaluate target-independent scope; specific subject rules stay unknown.

    A universal rule can decide the result only before any potentially applicable
    subject-specific rule. Do not guess group membership or ignore ACE order.
    """
    entries = parse_policy_acl(data, agents=True)
    if entries is None:
        return True
    for ace in entries:
        if ace.flags & 8 or (ace.template and ace.template.casefold() != template.casefold()):
            continue
        if ace.sid not in agent_token:
            if _unresolved_membership(ace.sid, agent_token):
                return None
            continue
        if set(ace.subjects) & {"S-1-1-0", "S-1-5-11"}:
            return ace.allow
        # Empty/subject-specific scopes cannot establish universal permission
        # or a universal block without resolving represented users.
        return None
    return False


def _unresolved_membership(sid: str, token: frozenset[str]) -> bool:
    if sid in token:
        return False
    domains = {item.rsplit("-", 1)[0] for item in token if item.startswith("S-1-5-21-")}
    # tokenGroups cannot prove non-membership of CA machine-local groups,
    # foreign-domain groups, or logon-type SIDs absent from LDAP token data.
    return not sid.startswith("S-1-5-21-") or sid.rsplit("-", 1)[0] not in domains
