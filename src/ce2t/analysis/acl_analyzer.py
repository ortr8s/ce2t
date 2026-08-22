from __future__ import annotations

from ce2t.models import AccessControlEntry, Principal, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_WRITE_PROP,
    GENERIC_ALL,
    GENERIC_WRITE,
    WRITE_DACL,
    WRITE_OWNER,
)

DANGEROUS_WRITE_MASK = (
    GENERIC_ALL | GENERIC_WRITE | WRITE_DACL | WRITE_OWNER | ADS_RIGHT_DS_WRITE_PROP
)


class ACLAnalyzer:
    """Evaluates normalized DACLs without performing directory queries."""

    @staticmethod
    def find_dangerous_aces(descriptor: SecurityDescriptor) -> tuple[AccessControlEntry, ...]:
        return tuple(
            ace for ace in descriptor.dacl if ace.allow and ace.access_mask & DANGEROUS_WRITE_MASK
        )

    @staticmethod
    def has_enroll_right(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.can_enroll(principal.token_sids)

    @staticmethod
    def has_generic_all(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, GENERIC_ALL)

    @staticmethod
    def has_generic_write(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, GENERIC_WRITE)

    @staticmethod
    def has_write_dacl(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, WRITE_DACL)

    @staticmethod
    def has_write_owner(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, WRITE_OWNER)

    @staticmethod
    def has_write_property(
        descriptor: SecurityDescriptor,
        principal: Principal,
        object_type: str | None = None,
    ) -> bool:
        return descriptor.has_access(
            principal.token_sids,
            ADS_RIGHT_DS_WRITE_PROP,
            object_type=object_type,
        )
