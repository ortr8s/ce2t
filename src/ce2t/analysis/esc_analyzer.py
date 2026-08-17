from __future__ import annotations

from collections.abc import Iterable

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.models import CollectionSnapshot, Finding


class CheckRegistry:
    def __init__(self, checks: Iterable[BaseCheck] | None = None) -> None:
        selected = tuple(checks) if checks is not None else (ESC1Check(),)
        self._checks = {check.esc_id.upper(): check for check in selected}

    def run_all(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for esc_id in sorted(self._checks):
            findings.extend(self._checks[esc_id].evaluate(snapshot))
        return findings

    def run_one(self, esc_id: str, snapshot: CollectionSnapshot) -> list[Finding]:
        return self._checks[esc_id.upper()].evaluate(snapshot)

    @property
    def esc_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._checks))


class ESCAnalyzer:
    def __init__(self, registry: CheckRegistry | None = None) -> None:
        self._registry = registry or CheckRegistry()

    def analyze(self, snapshot: CollectionSnapshot) -> list[Finding]:
        return self._registry.run_all(snapshot)
