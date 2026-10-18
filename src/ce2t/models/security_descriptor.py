from __future__ import annotations

from dataclasses import dataclass

from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_DS_WRITE_PROP,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
    DS_GENERIC_ALL,
    DS_GENERIC_EXECUTE,
    DS_GENERIC_READ,
    DS_GENERIC_WRITE,
    EVERYONE_SID,
    GENERIC_ALL,
    GENERIC_EXECUTE,
    GENERIC_READ,
    GENERIC_WRITE,
    OWNER_RIGHTS_SID,
    READ_CONTROL,
    WRITE_DACL,
    WRITE_OWNER,
)


@dataclass(frozen=True, slots=True)
class AccessControlEntry:
    principal_sid: str
    access_mask: int
    allow: bool
    object_type: str | None = None
    inherited: bool = False
    principal_name: str | None = None
    inherit_only: bool = False

    @property
    def controls_enrollment(self) -> bool:
        if self.inherit_only:
            return False
        if self.access_mask & GENERIC_ALL:
            return True
        if not self.access_mask & ADS_RIGHT_DS_CONTROL_ACCESS:
            return False
        return self.object_type in (None, CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT)

    @property
    def dangerous_rights(self) -> frozenset[str]:
        rights: set[str] = set()
        if self.access_mask & GENERIC_ALL:
            rights.add("GenericAll")
        if self.access_mask & GENERIC_WRITE:
            rights.add("GenericWrite")
        if self.access_mask & WRITE_DACL:
            rights.add("WriteDacl")
        if self.access_mask & WRITE_OWNER:
            rights.add("WriteOwner")
        if self.access_mask & ADS_RIGHT_DS_WRITE_PROP:
            rights.add("WriteProperty")
        return frozenset(rights)


@dataclass(frozen=True, slots=True)
class SecurityDescriptor:
    owner_sid: str | None
    dacl: tuple[AccessControlEntry, ...]
    null_dacl: bool = False
    access_evidence_complete: bool = True

    def can_enroll(self, token_sids: frozenset[str]) -> bool:
        """Evaluate the single enrollment right using canonical DACL order."""
        return self.has_access(
            token_sids,
            ADS_RIGHT_DS_CONTROL_ACCESS,
            object_type=CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
        )

    def allowed_enrollment_sids(self) -> frozenset[str]:
        if not self.access_evidence_complete:
            return frozenset()
        if self.null_dacl:
            return frozenset({EVERYONE_SID})
        denied: set[str] = set()
        allowed: set[str] = set()
        for ace in self.dacl:
            if not ace.controls_enrollment:
                continue
            sid = ace.principal_sid.upper()
            if not ace.allow:
                denied.add(sid)
                allowed.discard(sid)
            elif sid not in denied:
                allowed.add(sid)
        return frozenset(allowed)

    def has_access(
        self,
        token_sids: frozenset[str],
        required_mask: int,
        *,
        object_type: str | None = None,
    ) -> bool:
        if not self.access_evidence_complete:
            return False
        if self.null_dacl:
            return True
        normalized = {sid.upper() for sid in token_sids}
        remaining = _map_generic_rights(required_mask)
        is_owner = self.owner_sid is not None and self.owner_sid.upper() in normalized
        if is_owner:
            owner_rights = any(
                ace.principal_sid.upper() == OWNER_RIGHTS_SID and not ace.inherit_only
                for ace in self.dacl
            )
            if owner_rights:
                normalized.add(OWNER_RIGHTS_SID)
            else:
                remaining &= ~(WRITE_DACL | READ_CONTROL)
        if remaining == 0:
            return True
        for ace in self.dacl:
            if ace.inherit_only or ace.principal_sid.upper() not in normalized:
                continue
            effective_mask = _map_generic_rights(ace.access_mask)
            if ace.object_type is not None:
                # ObjectType scopes directory-specific rights, not standard rights
                # such as WRITE_DAC/WRITE_OWNER. A scoped grant is not an all-properties
                # grant; a scoped deny prevents claiming unrestricted property access.
                matches = (
                    object_type is not None and ace.object_type.casefold() == object_type.casefold()
                )
                if not matches and (object_type is not None or ace.allow):
                    effective_mask &= ~0x000001FF
            affected = remaining & effective_mask
            if not affected:
                continue
            if not ace.allow:
                return False
            remaining &= ~affected
            if remaining == 0:
                return True
        return False


def _map_generic_rights(mask: int) -> int:
    for generic, mapped in (
        (GENERIC_ALL, DS_GENERIC_ALL),
        (GENERIC_WRITE, DS_GENERIC_WRITE),
        (GENERIC_READ, DS_GENERIC_READ),
        (GENERIC_EXECUTE, DS_GENERIC_EXECUTE),
    ):
        if mask & generic:
            mask = (mask & ~generic) | mapped
    return mask
