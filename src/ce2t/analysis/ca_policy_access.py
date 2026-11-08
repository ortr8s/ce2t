from __future__ import annotations

from collections.abc import Iterable

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    CA_ACCESS_ENROLL,
    EVERYONE_SID,
    INHERIT_ONLY_ACE,
)
from ce2t.models.finding import ExploitabilityStatus as Status


def ca_enrollment_access(data: bytes, token: frozenset[str]) -> bool | None:
    return ca_service_access(data, token, CA_ACCESS_ENROLL)


def ca_service_access(data: bytes, token: frozenset[str], right: int) -> bool | None:
    entries = parse_policy_acl(data)
    if entries is None:
        return True
    unresolved_allow = unresolved_deny = False
    for ace in entries:
        if ace.flags & INHERIT_ONLY_ACE:
            continue
        grants = bool(ace.mask & right)
        # Generic mappings and host-local group memberships are not guessed.
        if not grants and not ace.mask & 0xF0000000:
            continue
        member = ace.sid in token
        if not member and not _unresolved_membership(ace.sid, token):
            continue
        if member and grants:
            # Only an earlier unresolved ACE of the opposite effect can change the outcome.
            if ace.allow:
                return None if unresolved_deny else True
            return None if unresolved_allow else False
        if ace.allow:
            unresolved_allow = True
        else:
            unresolved_deny = True
    return None if unresolved_allow else False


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
        if ace.flags & INHERIT_ONLY_ACE:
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
    entries = parse_policy_acl(data, agents=True)
    if entries is None:
        return True
    for ace in entries:
        if ace.flags & INHERIT_ONLY_ACE or (
            ace.template and ace.template.casefold() != template.casefold()
        ):
            continue
        if ace.sid not in agent_token:
            if _unresolved_membership(ace.sid, agent_token):
                return None
            continue
        if set(ace.subjects) & {EVERYONE_SID, AUTHENTICATED_USERS_SID}:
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


def combine_path_statuses(statuses: Iterable[Status]) -> Status:
    """One permitting path suffices; a blocked path does not hide an unknown one."""
    found = set(statuses)
    if Status.EXPLOITABLE in found:
        return Status.EXPLOITABLE
    if not found or Status.UNKNOWN in found:
        return Status.UNKNOWN
    return Status.NOT_EXPLOITABLE
