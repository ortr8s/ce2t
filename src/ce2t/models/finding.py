from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ExploitabilityStatus(StrEnum):
    EXPLOITABLE = "exploitable"
    NOT_EXPLOITABLE = "not_exploitable"
    UNKNOWN = "unknown"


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
