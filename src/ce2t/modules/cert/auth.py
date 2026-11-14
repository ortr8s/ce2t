from __future__ import annotations

from ce2t.application.cert.auth import CertAuthService
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.modules.base import BaseModule, ModuleOption


class CertAuthModule(BaseModule):
    name = "cert/auth"
    requires_session = False
    description = "Authenticate with a certificate to get an LDAP shell or a Kerberos TGT"
    options = (
        ModuleOption(
            name="PFX",
            required=True,
            artifact="PFX",
            description="PFX to authenticate with, as a loot ID from show loot or a file path.",
        ),
        ModuleOption(
            name="PFX_PASSWORD",
            sensitive=True,
            description="Password of the PFX. Entered at a hidden prompt.",
        ),
        ModuleOption(
            name="METHOD",
            default="schannel",
            description=(
                "schannel: open an LDAP shell as the certificate's account. pkinit: request a "
                "Kerberos TGT."
            ),
        ),
        ModuleOption(
            name="OUTPUT",
            description=(
                "File to write the Kerberos TGT (ccache) to. Defaults to a file named after "
                "the account in the workspace folder. Used by pkinit."
            ),
        ),
        ModuleOption(
            name="RECOVER_NT_HASH",
            default="false",
            description=(
                "true: also recover the account's NT hash (UnPAC-the-hash) and print it. Used "
                "by pkinit."
            ),
        ),
    )

    def __init__(self, service: CertAuthService | None = None) -> None:
        self._service = service or CertAuthService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
