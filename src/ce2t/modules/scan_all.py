from __future__ import annotations

from ce2t.application.scan_service import AssessmentResult, ScanService
from ce2t.modules.base import BaseModule, ModuleRunContext


class ScanAllModule(BaseModule):
    name = "scan/all"
    description = "Enumerate AD CS and run all implemented ESC checks."

    def __init__(self, service: ScanService | None = None) -> None:
        self._service = service or ScanService()

    def run(self, context: ModuleRunContext) -> AssessmentResult:
        return self._service.run(
            context.directory,
            context.domain,
            context.username,
            context.workspace,
            self.name,
            credentials=context.credentials,
            target_user=context.target_user,
            ca_server=context.ca_server,
            ca_address=context.ca_address,
            progress=context.progress,
        )
