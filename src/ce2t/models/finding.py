from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ExploitabilityStatus(StrEnum):
    EXPLOITABLE = "exploitable"
    NOT_EXPLOITABLE = "not_exploitable"
    UNKNOWN = "unknown"


class ReferenceRole(StrEnum):
    """Role an object plays in one exploitable combination. Extended per exploit module."""

    TEMPLATE = "template"
    ISSUING_CA = "issuing_ca"


@dataclass(frozen=True, slots=True)
class ObjectReference:
    """Link to an object the workspace already stores; never a copy of it."""

    role: ReferenceRole
    stable_id: str
    name: str
    distinguished_name: str = ""


@dataclass(frozen=True, slots=True)
class ExploitPath:
    """One coherent, independently exploitable combination of referenced objects."""

    references: tuple[ObjectReference, ...]

    def first(self, role: ReferenceRole) -> ObjectReference | None:
        return next((item for item in self.references if item.role is role), None)


@dataclass(frozen=True, slots=True)
class Evidence:
    source_dn: str
    attribute_name: str
    observed_value: str
    expected_secure_value: str
    explanation: str


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    fingerprint: str
    scan_id: str
    esc_id: str
    title: str
    severity: str
    confidence: str
    exploitability: ExploitabilityStatus
    exploitability_reason: str
    affected_object: str
    affected_reference: str
    description: str
    remediation: str
    evidence: tuple[Evidence, ...]
    prerequisites: tuple[str, ...]
    exploit_module: str | None
    related: tuple[ExploitPath, ...] = ()
