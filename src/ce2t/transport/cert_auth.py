"""Authenticates with a client certificate over LDAPS (Schannel) and reports the mapping."""
from __future__ import annotations

import os
import ssl
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from ldap3 import EXTERNAL, NONE, SASL, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from ce2t.transport.auth import ConnectionSettings


@dataclass(frozen=True, slots=True)
class CertificateIdentity:
    """Who the domain controller says the certificate is, if it accepted it at all."""

    authenticated: bool
    identity: str = ""
    errors: tuple[str, ...] = ()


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
