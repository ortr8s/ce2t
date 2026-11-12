from __future__ import annotations

from ce2t.application.cert.retrieve import CertRetrieveService
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.modules.base import BaseModule, ModuleOption


class CertRetrieveModule(BaseModule):
    name = "cert/retrieve"
    description = "Fetch a pending or approved request by id and package it with the saved key"
    options = (
        ModuleOption(name="CA", required=True, description="CA common name."),
        ModuleOption(
            name="REQUEST_ID",
            required=True,
            description="Request id the CA returned when cert/request did not issue.",
        ),
        ModuleOption(
            name="KEY",
            required=True,
            description="Private key file cert/request kept for this request (the .key.pem).",
        ),
        ModuleOption(name="OUTPUT", required=True, description="Path for the retrieved PFX."),
        ModuleOption(
            name="ENCRYPT_PFX",
            default="false",
            description="Encrypt the output PFX; ask for its password when run (true/false).",
        ),
        ModuleOption(
            name="PROTOCOL",
            default="icpr",
            description="icpr (RPC over the \\cert pipe, 445) or wcce (DCOM, 135 + dynamic port).",
        ),
    )

    def __init__(self, service: CertRetrieveService | None = None) -> None:
        self._service = service or CertRetrieveService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
