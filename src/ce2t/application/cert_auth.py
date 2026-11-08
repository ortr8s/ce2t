"""Authenticates with an issued certificate and reports the identity the domain maps it to.

METHOD schannel binds to LDAPS with the client certificate and reads back the mapped DN. METHOD
pkinit performs an RFC 4556 AS exchange to obtain a TGT, written as a ccache; with RECOVER_NT_HASH
it also recovers the account's NT hash by UnPAC-the-hash. Per the credential policy, the TGT and NT
hash are written to operator-chosen paths and never rendered in the result.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ce2t.application.options import boolean_option
from ce2t.application.outputs import create_private
from ce2t.codecs.certificate import describe, load_certificate_der, load_pfx, load_pfx_der
from ce2t.exceptions import ConfigurationError
from ce2t.modules.base import Artifact, ModuleResult, ModuleRunContext
from ce2t.transport.auth import ConnectionSettings
from ce2t.transport.cert_auth import PkinitAuthenticator, SchannelAuthenticator

SCHANNEL = "schannel"
PKINIT = "pkinit"


class CertAuthService:
    def __init__(
        self,
        authenticator: SchannelAuthenticator | None = None,
        pkinit: PkinitAuthenticator | None = None,
    ) -> None:
        self._authenticator = authenticator or SchannelAuthenticator()
        self._pkinit = pkinit or PkinitAuthenticator()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        method = context.values.get("METHOD", SCHANNEL).strip().casefold() or SCHANNEL
        if context.connection is None:
            raise ConfigurationError("Certificate authentication needs the connection settings")
        if method == SCHANNEL:
            return self._schannel(context, context.connection)
        if method == PKINIT:
            return self._pkinit_run(context, context.connection)
        raise ConfigurationError(f"METHOD must be {SCHANNEL} or {PKINIT}")

    def _schannel(
        self, context: ModuleRunContext, settings: ConnectionSettings
    ) -> ModuleResult:
        certificate_pem, key_pem = _load(context, load_pfx)
        context.progress(f"Binding to {settings.dc_ip} with the certificate")
        result = self._authenticator.authenticate(settings, certificate_pem, key_pem)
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

    def _pkinit_run(
        self, context: ModuleRunContext, settings: ConnectionSettings
    ) -> ModuleResult:
        want_nt_hash = boolean_option(context.values, "RECOVER_NT_HASH", default=False)
        certificate_der, key_der = _load(context, load_pfx_der)
        username = _principal(certificate_der)
        kdc_certificate_der = _load_kdc_certificate(context)

        ccache_path = _required_path(context, "OUTPUT")
        hash_path = _required_path(context, "CREDENTIAL_OUTPUT") if want_nt_hash else None

        # Claim both output paths before any network work, so an unusable path fails fast and a
        # pre-existing file is never clobbered. The material is written only once it arrives.
        ccache_handle = create_private(ccache_path, "OUTPUT")
        hash_handle = None
        ccache_written = False
        hash_written = False
        try:
            if hash_path is not None:
                hash_handle = create_private(hash_path, "CREDENTIAL_OUTPUT")
            context.progress(f"Requesting a ticket for {username} by PKINIT")
            result = self._pkinit.authenticate(
                settings,
                certificate_der,
                key_der,
                username,
                kdc_certificate_der,
                address=settings.dc_ip,
                want_nt_hash=want_nt_hash,
            )
            if not result.authenticated:
                return ModuleResult(
                    status="error",
                    messages=tuple(f"[WARNING]: {item}" for item in result.errors),
                )
            ccache_handle.write(result.ccache)
            ccache_handle.close()
            ccache_written = True
            messages = [f"Obtained a TGT for {result.identity}; ccache written to {ccache_path}."]
            artifacts = [Artifact(kind="ccache", path=str(ccache_path), detail=result.identity)]
            if hash_handle is not None:
                # The ticket arrived, so it is kept; only the hash recovery failed.
                if not result.nt_hash:
                    reasons = result.errors or ("The KDC returned no NT hash in the PAC.",)
                    messages.extend(f"[WARNING]: {item}" for item in reasons)
                    return ModuleResult(
                        status="error", messages=tuple(messages), artifacts=tuple(artifacts)
                    )
                hash_handle.write(f"{result.nt_hash}\n".encode())
                hash_handle.close()
                hash_written = True
                messages.append(f"NT hash recovered by UnPAC-the-hash; written to {hash_path}.")
                artifacts.append(Artifact(kind="nthash", path=str(hash_path), detail=username))
            return ModuleResult(status="ok", messages=tuple(messages), artifacts=tuple(artifacts))
        except OSError as exc:
            raise ConfigurationError(
                "Certificate authentication output could not be written"
            ) from exc
        finally:
            try:
                ccache_handle.close()
            finally:
                try:
                    if hash_handle is not None:
                        hash_handle.close()
                finally:
                    if not ccache_written:
                        ccache_path.unlink(missing_ok=True)
                    if hash_handle is not None and hash_path is not None and not hash_written:
                        hash_path.unlink(missing_ok=True)


def _load(
    context: ModuleRunContext, loader: Callable[[bytes, str], tuple[bytes, bytes]]
) -> tuple[bytes, bytes]:
    path = Path(context.values["PFX"].strip()).expanduser()
    try:
        return loader(path.read_bytes(), context.values.get("PFX_PASSWORD", ""))
    except OSError as exc:
        raise ConfigurationError(f"PFX could not be read: {path}") from exc
    except ValueError as exc:
        raise ConfigurationError(
            "PFX could not be opened; it may be encrypted, so set PFX_PASSWORD"
        ) from exc


def _principal(certificate_der: bytes) -> str:
    """The account to authenticate as: the certificate's UPN local part, else its subject CN."""
    subject, _, upn = describe(certificate_der)
    if upn:
        return upn.split("@", 1)[0]
    for component in subject.split(","):
        name, _, value = component.strip().partition("=")
        if name.upper() == "CN" and value:
            return value
    raise ConfigurationError("The certificate names no UPN or common name to authenticate as")


def _required_path(context: ModuleRunContext, option: str) -> Path:
    value = context.values.get(option, "").strip()
    if not value:
        raise ConfigurationError(f"METHOD pkinit requires {option}")
    return Path(value).expanduser()


def _load_kdc_certificate(context: ModuleRunContext) -> bytes:
    """Load optional KDC_CERT; without it, the KDC reply is not authenticated."""
    value = context.values.get("KDC_CERT", "").strip()
    if not value:
        return b""
    path = Path(value).expanduser()
    try:
        return load_certificate_der(path.read_bytes())
    except OSError as exc:
        raise ConfigurationError(f"KDC_CERT could not be read: {path}") from exc
    except ValueError as exc:
        raise ConfigurationError(f"KDC_CERT is not a PEM or DER certificate: {path}") from exc
