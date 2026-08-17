from __future__ import annotations

from dataclasses import dataclass

from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
    GENERIC_ALL,
)


@dataclass(frozen=True, slots=True)
class AccessControlEntry:
    principal_sid: str
    access_mask: int
    allow: bool
    object_type: str | None = None
    inherited: bool = False

    @property
    def controls_enrollment(self) -> bool:
        if self.access_mask & GENERIC_ALL:
            return True
        if not self.access_mask & ADS_RIGHT_DS_CONTROL_ACCESS:
            return False
        return self.object_type in (None, CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT)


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
