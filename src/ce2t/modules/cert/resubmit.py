from __future__ import annotations

from ce2t.application.cert.resubmit import CertResubmitService
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.modules.base import BaseModule, ModuleOption


class CertResubmitModule(BaseModule):
    name = "cert/resubmit"
    description = "Resubmit a pending or denied CA request over MS-CSRA"
    options = (
        ModuleOption(name="CA", required=True, description="CA common name."),
        ModuleOption(
            name="REQUEST_ID", required=True,
            description="ID of the pending or denied request on this CA.",
        ),
        ModuleOption(
            name="DRY_RUN", default="true",
            description="true: show the plan. Set false to resubmit the request at the CA.",
        ),
    )

    def __init__(self, service: CertResubmitService | None = None) -> None:
        self._service = service or CertResubmitService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
