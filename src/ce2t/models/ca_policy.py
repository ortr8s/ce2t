from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Literal

from ce2t.models.constants import (
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    IF_ENFORCEENCRYPTICERTREQUEST,
    IF_NORPCICERTREQUEST,
    MICROSOFT_DEFAULT_POLICY_MODULE,
    REQDISP_ISSUE,
    REQDISP_MASK,
    REQDISP_PENDINGFIRST,
    SZOID_NTDS_CA_SECURITY_EXT,
)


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
    edit_flags: int | None = None
    disabled_extensions: tuple[str, ...] | None = None
    interface_flags: int | None = None
    errors: tuple[str, ...] = ()
    reader_identity: str = ""
    field_sources: tuple[tuple[str, str], ...] = ()
    rrp_connection_status: int | None = None
    service_actions: tuple[str, ...] = ()
    agent_restrictions_observation: AgentRestrictionObservation | None = None
    officer_restrictions_enabled: bool | None = None

    def uses_default_policy_module(self) -> bool:
        return self.policy_module == MICROSOFT_DEFAULT_POLICY_MODULE

    def requires_pending_approval(self) -> bool:
        return self.request_disposition is not None and bool(
            self.request_disposition & REQDISP_PENDINGFIRST
        )

    def issues_automatically(self) -> bool | None:
        """None when the request disposition was not collected."""
        if self.request_disposition is None:
            return None
        return self.request_disposition & REQDISP_MASK == REQDISP_ISSUE

    def allows_requester_san(self) -> bool | None:
        """None when EditFlags was not collected."""
        if self.edit_flags is None:
            return None
        return bool(self.edit_flags & EDITF_ATTRIBUTESUBJECTALTNAME2)

    def omits_security_extension(self) -> bool | None:
        """None when DisableExtensionList was not collected."""
        if self.disabled_extensions is None:
            return None
        return SZOID_NTDS_CA_SECURITY_EXT in self.disabled_extensions

    def accepts_unencrypted_rpc_requests(self) -> bool | None:
        """None when InterfaceFlags was not collected."""
        if self.interface_flags is None:
            return None
        return not self.interface_flags & (IF_ENFORCEENCRYPTICERTREQUEST | IF_NORPCICERTREQUEST)


def policy_to_dict(policy: CAServicePolicy) -> dict[str, Any]:
    result = asdict(policy)
    for field in ("security", "agent_restrictions"):
        value = getattr(policy, field)
        result[field] = value.hex() if value is not None else None
    return result


def policy_from_dict(value: dict[str, Any]) -> CAServicePolicy:
    return CAServicePolicy(
        security=bytes.fromhex(value["security"]) if value.get("security") is not None else None,
        agent_restrictions=(
            bytes.fromhex(value["agent_restrictions"])
            if value.get("agent_restrictions") is not None
            else None
        ),
        restrictions_enabled=value.get("restrictions_enabled"),
        policy_module=value.get("policy_module", ""),
        request_disposition=value.get("request_disposition"),
        edit_flags=value.get("edit_flags"),
        disabled_extensions=(
            tuple(value["disabled_extensions"])
            if value.get("disabled_extensions") is not None
            else None
        ),
        interface_flags=value.get("interface_flags"),
        errors=tuple(value.get("errors", ())),
        reader_identity=value.get("reader_identity", ""),
        field_sources=tuple(tuple(item) for item in value.get("field_sources", ())),
        rrp_connection_status=value.get("rrp_connection_status"),
        service_actions=tuple(value.get("service_actions", ())),
        agent_restrictions_observation=(
            AgentRestrictionObservation(**value["agent_restrictions_observation"])
            if value.get("agent_restrictions_observation") is not None else None
        ),
        officer_restrictions_enabled=value.get("officer_restrictions_enabled"),
    )
