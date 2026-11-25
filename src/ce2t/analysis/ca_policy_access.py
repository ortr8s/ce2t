from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    CA_ACCESS_ENROLL,
    EVERYONE_SID,
    INHERIT_ONLY_ACE,
)
from ce2t.models.finding import ExploitabilityStatus as Status

_UNIVERSAL = frozenset({EVERYONE_SID, AUTHENTICATED_USERS_SID})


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


@dataclass(frozen=True, slots=True)
class AgentSubjectScope:
    """Represented subjects an agent token may act for on one template.

    Derived from the enrollment-agent ACL itself: its entries name their subjects, so the
    scope is a collection result rather than a hypothesis the operator has to supply.
    """

    unrestricted: bool = False
    allowed: tuple[str, ...] = ()
    uncertainties: tuple[str, ...] = ()
    except_members_of: tuple[str, ...] = ()

    @property
    def status(self) -> Status:
        """A named or universal subject permits the path; only an empty scope blocks it."""
        if self.unrestricted or self.allowed:
            return Status.EXPLOITABLE
        return Status.UNKNOWN if self.uncertainties else Status.NOT_EXPLOITABLE


def agent_subject_scope(
    data: bytes, agent_token: frozenset[str], template: str
) -> AgentSubjectScope:
    entries = parse_policy_acl(data, agents=True)
    if entries is None:  # A null DACL restricts neither the agent nor any subject.
        return AgentSubjectScope(unrestricted=True)
    # The first applicable entry decides a subject, so a leading deny survives a later allow.
    decided: dict[str, bool] = {}
    # A deny reaches subjects it does not name: every subject when it names a universal SID,
    # and members of a group SID, whose membership this scope never reads.
    denies_all = deny_unsettled = False
    excluded: set[str] = set()
    exceptions: tuple[str, ...] | None = None
    uncertainties: list[str] = []
    for ace in entries:
        if ace.flags & INHERIT_ONLY_ACE:
            continue
        if ace.template and ace.template.casefold() != template.casefold():
            continue
        applies = ace.sid in agent_token
        if not applies and not _unresolved_membership(ace.sid, agent_token):
            continue
        if not ace.allow:
            if not ace.subjects or set(ace.subjects) & _UNIVERSAL:
                denies_all |= applies and bool(ace.subjects)
                deny_unsettled |= not applies or not ace.subjects
            else:
                excluded.update(ace.subjects)
        if not applies:
            uncertainties.append(f"Agent membership of {ace.sid} is not decidable from tokenGroups")
            continue
        if not ace.subjects:  # Do not invent semantics for an undocumented empty SID array.
            uncertainties.append("An enrollment-agent entry carries no subject SIDs")
            continue
        for sid in ace.subjects:
            if sid in decided:
                continue
            if ace.allow and denies_all:
                decided[sid] = False
            elif ace.allow and (deny_unsettled or (excluded and sid not in _UNIVERSAL)):
                uncertainties.append(f"Allow for {sid} follows a deny that may cover it")
            else:
                decided[sid] = ace.allow
                if ace.allow and sid in _UNIVERSAL and exceptions is None:
                    exceptions = tuple(sorted(excluded))
    return AgentSubjectScope(
        # An allowed universal SID widens the scope past the SIDs the ACL happens to name.
        unrestricted=any(decided.get(sid, False) for sid in _UNIVERSAL),
        allowed=tuple(sorted(sid for sid, allow in decided.items() if allow)),
        uncertainties=tuple(dict.fromkeys(uncertainties)),
        except_members_of=exceptions or (),
    )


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
