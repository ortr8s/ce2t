from __future__ import annotations

from dataclasses import dataclass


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
