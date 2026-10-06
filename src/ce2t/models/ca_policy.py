from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, slots=True)
class AgentRestrictionObservation:
    source: str
    outcome: Literal["absent", "disabled", "present", "unreadable", "invalid"]
    status: int | None = None


@dataclass(frozen=True, slots=True)
class CAServicePolicy:
    """CA service evidence, deliberately separate from the LDAP object's ACL."""

    security: bytes | None = None
    agent_restrictions: bytes | None = None
    restrictions_enabled: bool | None = None
    policy_module: str = ""
    request_disposition: int | None = None
    errors: tuple[str, ...] = ()
    reader_identity: str = ""
    field_sources: tuple[tuple[str, str], ...] = ()
    rrp_connection_status: int | None = None
    service_actions: tuple[str, ...] = ()
    agent_restrictions_observation: AgentRestrictionObservation | None = None
