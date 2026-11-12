from __future__ import annotations

from ce2t.application.cert.auth import CertAuthService
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.modules.base import BaseModule, ModuleOption


class CertAuthModule(BaseModule):
    name = "cert/auth"
    requires_session = False
    description = (
        "Authenticate with a certificate: pkinit for a TGT, or schannel for an LDAP shell "
        "as the mapped identity"
    )
    options = (
        ModuleOption(name="PFX", required=True, description="PKCS#12 certificate and key file."),
        ModuleOption(
            name="PFX_PASSWORD", sensitive=True, description="Passphrase protecting the PFX."
        ),
        ModuleOption(
            name="METHOD",
            default="schannel",
            description=(
                "schannel (LDAPS client cert; opens an LDAP shell as the mapped identity) "
                "or pkinit (Kerberos TGT)."
            ),
        ),
        ModuleOption(
            name="OUTPUT", description="pkinit: path for the obtained TGT (ccache)."
        ),
        ModuleOption(
            name="RECOVER_NT_HASH",
            default="false",
            description="pkinit: also recover the NT hash by UnPAC-the-hash (true/false).",
        ),
        ModuleOption(
            name="CREDENTIAL_OUTPUT",
            description="pkinit: path for the recovered NT hash when RECOVER_NT_HASH is set.",
        ),
    )

    def __init__(self, service: CertAuthService | None = None) -> None:
        self._service = service or CertAuthService()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        return self._service.run(context)
