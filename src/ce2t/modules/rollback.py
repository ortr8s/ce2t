from __future__ import annotations

from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.rollback import RollbackService
from ce2t.modules.base import BaseModule, ModuleOption


class RollbackModule(BaseModule):
    name = "exploit/rollback"
    description = "Restore the directory and CA modifications listed by show rollbacks"
    options = (
        ModuleOption(
            name="DRY_RUN",
            default="true",
            description="true: list what would be restored. Set false to restore.",
        ),
    )

    def __init__(self, service: RollbackService | None = None) -> None:
        self._service = service or RollbackService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
