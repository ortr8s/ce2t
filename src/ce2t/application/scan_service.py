from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.application.ca_assessment import CAAssessmentCollector
from ce2t.enumeration.data_collector import DataCollector
from ce2t.exceptions import ConfigurationError
from ce2t.models import CollectionSnapshot, Finding
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca_policy import CAPolicyReader
from ce2t.transport.interfaces import DirectoryTransport
from ce2t.workspace.store import WorkspaceDatabase


@dataclass(frozen=True, slots=True)
class AssessmentResult:
    snapshot: CollectionSnapshot
    findings: tuple[Finding, ...]


class ScanService:
    def __init__(
        self, analyzer: ESCAnalyzer | None = None, reader: CAPolicyReader | None = None
    ) -> None:
        self._analyzer = analyzer or ESCAnalyzer()
        self._ca_collector = CAAssessmentCollector(reader)

    def run(
        self,
        directory: DirectoryTransport,
        domain: str,
        username: str,
        workspace: WorkspaceDatabase,
        module_name: str,
        *,
        credentials: CredentialMaterial | None = None,
        target_user: str = "",
        ca_server: str = "",
        ca_address: str = "",
        ca_file: str = "",
        progress: Callable[[str], None] = lambda _: None,
    ) -> AssessmentResult:
        try:
            if credentials is not None and credentials.username.strip().casefold() != (
                username.strip().casefold()
            ):
                raise ConfigurationError(
                    "CA credentials must match the connected assessment account"
                )
            snapshot = DataCollector(directory, domain, username).collect_all()
            if credentials is not None:
                snapshot = self._ca_collector.enrich(
                    snapshot,
                    directory,
                    domain,
                    credentials,
                    target_user=target_user,
                    ca_server=ca_server,
                    ca_address=ca_address,
                    ca_file=ca_file,
                    progress=progress,
                )
            findings = self._analyzer.analyze(snapshot)
            workspace.save_assessment(snapshot, findings, module_name)
            return AssessmentResult(snapshot=snapshot, findings=tuple(findings))
        finally:
            if credentials is not None:
                credentials.clear()
