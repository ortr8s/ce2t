from __future__ import annotations

from dataclasses import dataclass

from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.enumeration.data_collector import DataCollector
from ce2t.models import CollectionSnapshot, Finding
from ce2t.transport.interfaces import DirectoryTransport
from ce2t.workspace.store import WorkspaceDatabase


@dataclass(frozen=True, slots=True)
class AssessmentResult:
    snapshot: CollectionSnapshot
    findings: tuple[Finding, ...]


class ScanService:
    def __init__(self, analyzer: ESCAnalyzer | None = None) -> None:
        self._analyzer = analyzer or ESCAnalyzer()

    def run(
        self,
        directory: DirectoryTransport,
        domain: str,
        username: str,
        workspace: WorkspaceDatabase,
        module_name: str,
    ) -> AssessmentResult:
        snapshot = DataCollector(directory, domain, username).collect_all()
        findings = self._analyzer.analyze(snapshot)
        workspace.save_assessment(snapshot, findings, module_name)
        return AssessmentResult(snapshot=snapshot, findings=tuple(findings))
