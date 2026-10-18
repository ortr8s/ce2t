"""Authenticates with an issued certificate and reports the identity the domain maps it to."""
from __future__ import annotations

from pathlib import Path

from ce2t.codecs.certificate import load_pfx
from ce2t.exceptions import ConfigurationError
from ce2t.modules.base import ModuleResult, ModuleRunContext
from ce2t.transport.cert_auth import SchannelAuthenticator

SCHANNEL = "schannel"
PKINIT = "pkinit"
PKINIT_UNAVAILABLE = (
    "METHOD pkinit is designed but not implemented: impacket 0.13 provides the PKINIT "
    "pre-authentication types but none of the AuthPack/PA-PK-AS-REQ ASN.1, CMS signing or "
    "Diffie-Hellman exchange it needs. Use METHOD schannel."
)


class CertAuthService:
    def __init__(self, authenticator: SchannelAuthenticator | None = None) -> None:
        self._authenticator = authenticator or SchannelAuthenticator()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        method = context.values.get("METHOD", SCHANNEL).strip().casefold() or SCHANNEL
        if method == PKINIT:
            raise ConfigurationError(PKINIT_UNAVAILABLE)
        if method != SCHANNEL:
            raise ConfigurationError(f"METHOD must be {SCHANNEL} or {PKINIT}")
        if context.connection is None:
            raise ConfigurationError("Certificate authentication needs the connection settings")

        path = Path(context.values["PFX"].strip()).expanduser()
        try:
            certificate_pem, key_pem = load_pfx(
                path.read_bytes(), context.values.get("PFX_PASSWORD", "")
            )
        except OSError as exc:
            raise ConfigurationError(f"PFX could not be read: {path}") from exc
        except ValueError as exc:
            raise ConfigurationError(
                "PFX could not be opened; it may be encrypted, so set PFX_PASSWORD"
            ) from exc

        context.progress(f"Binding to {context.connection.dc_ip} with the certificate")
        result = self._authenticator.authenticate(context.connection, certificate_pem, key_pem)
        if not result.authenticated:
            return ModuleResult(
                status="error", messages=tuple(f"[WARNING]: {item}" for item in result.errors)
            )
        return ModuleResult(
            status="ok",
            messages=(
                f"The domain controller mapped the certificate to {result.identity}.",
                "Authentication only; no credential material was recovered from the ticket.",
            ),
        )
