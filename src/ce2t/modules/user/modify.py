from __future__ import annotations

from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.user.modify import UserModifyService
from ce2t.modules.base import BaseModule, ModuleOption


class UserModifyModule(BaseModule):
    name = "user/modify"
    description = "Change the UPN of one user and record its previous value for rollback"
    options = (
        ModuleOption(
            name="USER",
            required=True,
            description="User to modify, by sAMAccountName, current UPN or distinguished name.",
        ),
        ModuleOption(
            name="UPN",
            required=True,
            description="New userPrincipalName for the selected user.",
        ),
        ModuleOption(
            name="DRY_RUN",
            default="true",
            description="true: show the current and new UPN. false: write the change.",
        ),
    )

    def __init__(self, service: UserModifyService | None = None) -> None:
        self._service = service or UserModifyService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
