from __future__ import annotations

from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.scan_service import ScanService
from ce2t.modules.base import BaseModule


class ScanAllModule(BaseModule):
    name = "scan/all"
    description = "Enumerate AD CS and run all implemented ESC checks."

    def __init__(self, service: ScanService | None = None) -> None:
        self._service = service or ScanService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        result = self._service.run(
            context.require_directory(),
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
        return ModuleResult(
            status="ok", findings=result.findings, snapshot=result.snapshot
        )
