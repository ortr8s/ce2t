from __future__ import annotations

from dataclasses import dataclass

from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_DS_WRITE_PROP,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
    GENERIC_ALL,
    GENERIC_WRITE,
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

    @property
    def controls_enrollment(self) -> bool:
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

    def can_enroll(self, token_sids: frozenset[str]) -> bool:
        """Evaluate the single enrollment right using canonical DACL order."""
        normalized = {sid.upper() for sid in token_sids}
        for ace in self.dacl:
            if ace.principal_sid.upper() not in normalized or not ace.controls_enrollment:
                continue
            return ace.allow
        return False

    def allowed_enrollment_sids(self) -> frozenset[str]:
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
        normalized = {sid.upper() for sid in token_sids}
        remaining = required_mask
        for ace in self.dacl:
            if ace.principal_sid.upper() not in normalized:
                continue
            if object_type is not None and ace.object_type not in (None, object_type):
                continue
            effective_mask = ace.access_mask
            if effective_mask & GENERIC_ALL:
                effective_mask |= required_mask
            affected = remaining & effective_mask
            if not affected:
                continue
            if not ace.allow:
                return False
            remaining &= ~affected
            if remaining == 0:
                return True
        return False
