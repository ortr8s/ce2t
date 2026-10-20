"""Authenticates with a client certificate: Schannel over LDAPS, or PKINIT against the KDC."""
from __future__ import annotations

import json
import os
import ssl
import subprocess
import sys
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ldap3 import EXTERNAL, NONE, SASL, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from ce2t.transport.auth import ConnectionSettings

PKINIT_WORKER_MODULE = "ce2t.transport.pkinit_worker"


@dataclass(frozen=True, slots=True)
class CertificateIdentity:
    """Who the domain controller says the certificate is, if it accepted it at all."""

    authenticated: bool
    identity: str = ""
    errors: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PkinitResult:
    """A PKINIT exchange outcome. ccache and nt_hash are credential material, kept out of repr."""

    authenticated: bool
    identity: str = ""
    realm: str = ""
    ccache: bytes = b""
    nt_hash: str = ""
    errors: tuple[str, ...] = ()

    def __repr__(self) -> str:  # Never let key material reach a traceback or log.
        return f"PkinitResult(authenticated={self.authenticated}, identity={self.identity!r})"


class PkinitAuthenticator:
    """Drives the isolated PKINIT worker, as the enrollment driver drives the ICPR worker."""

    def authenticate(
        self,
        settings: ConnectionSettings,
        certificate_der: bytes,
        key_der: bytes,
        username: str,
        kdc_certificate_der: bytes = b"",
        *,
        address: str = "",
        want_nt_hash: bool = False,
        timeout: float = 60,
    ) -> PkinitResult:
        payload = json.dumps(
            {
                "dc_host": settings.dc_host_name,
                "address": address,
                "domain": settings.domain,
                "username": username,
                "certificate": certificate_der.hex(),
                "key": key_der.hex(),
                "kdc_certificate": kdc_certificate_der.hex(),
                "want_nthash": want_nt_hash,
            }
        )
        try:
            result = subprocess.run(  # noqa: S603 - fixed argv, this interpreter and package
                [sys.executable, "-m", PKINIT_WORKER_MODULE],
                input=payload,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode:
                return PkinitResult(False, errors=("PKINIT worker failed; details redacted",))
            return _pkinit_result(json.loads(result.stdout))
        except subprocess.TimeoutExpired:
            return PkinitResult(False, errors=("PKINIT timed out",))
        except (OSError, ValueError, TypeError, KeyError):
            return PkinitResult(False, errors=("PKINIT response unavailable or malformed",))


def _pkinit_result(value: dict[str, Any]) -> PkinitResult:
    if not value.get("authenticated"):
        return PkinitResult(False, errors=tuple(value.get("errors", ())))
    ccache = value.get("ccache") or ""
    nt_hash = value.get("nthash") or ""
    return PkinitResult(
        authenticated=True,
        identity=str(value.get("identity", "")),
        realm=str(value.get("realm", "")),
        ccache=bytes.fromhex(ccache),
        nt_hash=str(nt_hash),
        errors=tuple(value.get("errors", ())),
    )


class SchannelAuthenticator:
    def authenticate(
        self, settings: ConnectionSettings, certificate_pem: bytes, key_pem: bytes
    ) -> CertificateIdentity:
        directory = Path(tempfile.mkdtemp(prefix="ce2t-schannel-"))
        certificate_path = directory / "client.crt"
        key_path = directory / "client.key"
        try:
            _write_private(certificate_path, certificate_pem)
            _write_private(key_path, key_pem)
            return self._bind(settings, certificate_path, key_path)
        finally:
            for path in (certificate_path, key_path):
                if path.exists():
                    path.unlink()
            directory.rmdir()

    @staticmethod
    def _bind(
        settings: ConnectionSettings, certificate_path: Path, key_path: Path
    ) -> CertificateIdentity:
        tls = Tls(
            local_certificate_file=str(certificate_path),
            local_private_key_file=str(key_path),
            validate=ssl.CERT_REQUIRED if settings.verify_tls else ssl.CERT_NONE,
            version=ssl.PROTOCOL_TLS_CLIENT,
            ca_certs_file=str(settings.ca_file) if settings.ca_file else None,
            valid_names=[settings.dc_host_name] if settings.dc_host_name else None,
            sni=settings.dc_host_name or None,
        )
        server = Server(
            settings.dc_ip,
            port=636,
            use_ssl=True,
            tls=tls,
            connect_timeout=settings.connect_timeout,
            get_info=NONE,
        )
        connection = Connection(
            server,
            authentication=SASL,
            sasl_mechanism=EXTERNAL,
            auto_referrals=False,
            check_names=False,
            read_only=True,
            raise_exceptions=True,
        )
        try:
            connection.open()
            if not connection.bind():
                return CertificateIdentity(
                    authenticated=False, errors=("The domain controller rejected the certificate",)
                )
            identity = connection.extend.standard.who_am_i() or ""
            return CertificateIdentity(authenticated=True, identity=str(identity))
        except (LDAPException, OSError, ssl.SSLError) as exc:
            # Never stringify the exception: it can carry certificate and key material.
            return CertificateIdentity(
                authenticated=False,
                errors=(f"Schannel authentication failed ({type(exc).__name__})",),
            )
        finally:
            with suppress(LDAPException, OSError):
                connection.unbind()


def _write_private(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
