from __future__ import annotations

from ce2t.application.cert.retrieve import CertRetrieveService
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.modules.base import BaseModule, ModuleOption


class CertRetrieveModule(BaseModule):
    name = "cert/retrieve"
    description = "Retrieve the certificate of a pending or approved request and save it as a PFX"
    options = (
        ModuleOption(
            name="CA",
            required=True,
            description="Common name of the CA.",
        ),
        ModuleOption(
            name="REQUEST_ID",
            required=True,
            description="Request ID that cert/request reported.",
        ),
        ModuleOption(
            name="KEY",
            required=True,
            artifact="KEY",
            description=(
                "Private key that cert/request saved for this request, as a loot ID or a "
                "file path."
            ),
        ),
        ModuleOption(
            name="OUTPUT",
            description=(
                "File to write the retrieved PFX to. Defaults to the path cert/request chose "
                "for this request."
            ),
        ),
        ModuleOption(
            name="ENCRYPT_PFX",
            default="false",
            description=(
                "true: encrypt the PFX and ask for its password at run. false: write it "
                "unencrypted."
            ),
        ),
        ModuleOption(
            name="PROTOCOL",
            default="icpr",
            description=(
                "Enrollment protocol: icpr (RPC over SMB, port 445) or wcce (DCOM, port 135 and a "
                "dynamic port)."
            ),
        ),
    )

    def __init__(self, service: CertRetrieveService | None = None) -> None:
        self._service = service or CertRetrieveService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
