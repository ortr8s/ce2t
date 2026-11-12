from __future__ import annotations

from collections.abc import Iterable

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.analysis.checks.esc2 import ESC2Check
from ce2t.analysis.checks.esc3 import ESC3Check
from ce2t.analysis.checks.esc4 import ESC4Check
from ce2t.analysis.checks.esc5 import ESC5Check
from ce2t.analysis.checks.esc6 import ESC6Check
from ce2t.analysis.checks.esc7 import ESC7Check
from ce2t.analysis.checks.esc8 import ESC8Check
from ce2t.analysis.checks.esc9 import ESC9Check
from ce2t.analysis.checks.esc11 import ESC11Check
from ce2t.analysis.checks.esc13 import ESC13Check
from ce2t.analysis.checks.esc15 import ESC15Check
from ce2t.analysis.checks.esc16 import ESC16Check
from ce2t.analysis.checks.esc17 import ESC17Check
from ce2t.analysis.exploitability.evaluator import ExploitabilityEvaluator
from ce2t.exceptions import AnalysisError
from ce2t.models import CollectionSnapshot, Finding


class CheckRegistry:
    def __init__(self, checks: Iterable[BaseCheck] | None = None) -> None:
        selected = (
            tuple(checks)
            if checks is not None
            else (
                ESC1Check(), ESC2Check(), ESC3Check(), ESC4Check(), ESC5Check(), ESC6Check(),
                ESC7Check(), ESC8Check(), ESC9Check(), ESC11Check(), ESC13Check(),
                ESC15Check(), ESC16Check(), ESC17Check(),
            )
        )
        self._checks: dict[str, BaseCheck] = {}
        for check in selected:
            self.register(check)

    def register(self, check: BaseCheck) -> None:
        esc_id = check.esc_id.upper()
        if esc_id in self._checks:
            raise AnalysisError(f"Duplicate check registration: {esc_id}")
        self._checks[esc_id] = check

    def run_all(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for esc_id in sorted(self._checks):
            findings.extend(self._checks[esc_id].evaluate(snapshot))
        return findings

    def run_one(self, esc_id: str, snapshot: CollectionSnapshot) -> list[Finding]:
        normalized = esc_id.upper()
        if normalized not in self._checks:
            raise AnalysisError(f"Unknown ESC check: {normalized}")
        return self._checks[normalized].evaluate(snapshot)

    @property
    def esc_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._checks))


class ESCAnalyzer:
    def __init__(
        self,
        registry: CheckRegistry | None = None,
        exploitability: ExploitabilityEvaluator | None = None,
    ) -> None:
        self._registry = registry or CheckRegistry()
        self._exploitability = exploitability or ExploitabilityEvaluator()

    def analyze(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings = self._registry.run_all(snapshot)
        return self._exploitability.evaluate_all(findings, snapshot)

    def run_check(self, esc_id: str, snapshot: CollectionSnapshot) -> list[Finding]:
        findings = self._registry.run_one(esc_id, snapshot)
        return self._exploitability.evaluate_all(findings, snapshot)
