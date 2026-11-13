from __future__ import annotations

from ce2t.application.cert.resubmit import CertResubmitService
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.modules.base import BaseModule, ModuleOption


class CertResubmitModule(BaseModule):
    name = "cert/resubmit"
    description = "Resubmit a pending or denied request so that the CA issues it"
    options = (
        ModuleOption(
            name="CA",
            required=True,
            description="Common name of the CA.",
        ),
        ModuleOption(
            name="REQUEST_ID",
            required=True,
            description="ID of the pending or denied request.",
        ),
        ModuleOption(
            name="DRY_RUN",
            default="true",
            description="true: show the plan. false: resubmit the request.",
        ),
    )

    def __init__(self, service: CertResubmitService | None = None) -> None:
        self._service = service or CertResubmitService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
