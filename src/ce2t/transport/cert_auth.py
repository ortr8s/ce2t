from __future__ import annotations

import json
import os
import ssl
import struct
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ldap3 import BASE, NONE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from ce2t.models.certificate import PkinitResult
from ce2t.transport.auth import ConnectionSettings

PKINIT_WORKER_MODULE = "ce2t.transport.pkinit_worker"


class PkinitAuthenticator:
    """Drives the isolated PKINIT worker, as the enrollment driver drives the ICPR worker."""

    def authenticate(
        self,
        settings: ConnectionSettings,
        certificate_der: bytes,
        key_der: bytes,
        username: str,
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


@dataclass
class SchannelSession:
    """A bound Schannel connection and the identity the domain controller mapped it to."""

    authenticated: bool
    identity: str = ""
    base_dn: str = ""
    connection: Connection | None = None
    errors: tuple[str, ...] = ()


class SchannelAuthenticator:
    @contextmanager
    def session(
        self, settings: ConnectionSettings, certificate_pem: bytes, key_pem: bytes
    ) -> Iterator[SchannelSession]:
        """Bind over LDAPS with the client certificate and keep the connection open.

        The connection is writable, so the caller can act as the mapped identity; it and the
        temporary key material are torn down on exit.
        """
        directory = Path(tempfile.mkdtemp(prefix="ce2t-schannel-"))
        certificate_path = directory / "client.crt"
        key_path = directory / "client.key"
        connection: Connection | None = None
        try:
            _write_private(certificate_path, certificate_pem)
            _write_private(key_path, key_pem)
            connection, result = self._open(settings, certificate_path, key_path)
            yield result
        finally:
            if connection is not None:
                with suppress(LDAPException, OSError):
                    connection.unbind()
            for path in (certificate_path, key_path):
                if path.exists():
                    path.unlink()
            directory.rmdir()

    @staticmethod
    def _open(
        settings: ConnectionSettings, certificate_path: Path, key_path: Path
    ) -> tuple[Connection | None, SchannelSession]:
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
            auto_referrals=False,
            check_names=False,
            raise_exceptions=False,
            # ldap3 packs SO_RCVTIMEO as integer seconds on Unix, even for 10.0.
            receive_timeout=max(1, int(settings.connect_timeout)),
        )
        handed_off = False
        try:
            # AD authenticates the client certificate during the LDAPS handshake.
            # SASL EXTERNAL is only valid after StartTLS, not on port 636 (MS-ADTS 5.1.1.2).
            connection.open()
            identity = connection.extend.standard.who_am_i()
            if not isinstance(identity, str) or not identity.strip():
                return None, SchannelSession(
                    authenticated=False,
                    errors=("The domain controller did not confirm a certificate identity",),
                )
            base_dn = _base_dn(connection)
            if not base_dn:
                return None, SchannelSession(
                    authenticated=False,
                    errors=("The domain controller returned no defaultNamingContext",),
                )
            handed_off = True
            return connection, SchannelSession(
                authenticated=True,
                identity=identity,
                base_dn=base_dn,
                connection=connection,
            )
        except (LDAPException, OSError, ssl.SSLError, struct.error) as exc:
            # Classify known causes, but never echo exception text or credential material.
            return None, SchannelSession(
                authenticated=False,
                errors=(_schannel_error(exc),),
            )
        finally:
            if not handed_off:
                with suppress(LDAPException, OSError):
                    connection.unbind()


def _schannel_error(exc: Exception) -> str:
    """ldap3 wraps TLS/socket causes in text; expose only fixed diagnostic messages."""
    detail = str(exc).casefold()
    hints = (
        (("unable to get local issuer certificate", "unable to verify the first certificate",
          "unable to verify first certificate", "self-signed certificate",
          "self signed certificate"),
         "The DC TLS certificate chain is not trusted. Set CA_TLS_CERT to a PEM file "
         "containing the trusted issuing CA chain."),
        (("doesn't match any name", "hostname mismatch", "ip address mismatch"),
         "The DC TLS certificate name does not match. Check DC_HOST_NAME."),
        (("certificate has expired", "certificate is not yet valid"),
         "A certificate in the DC TLS chain is outside its validity period. "
         "Check the certificates and local clock."),
        (("certificate_verify_failed",),
         "DC TLS certificate verification failed. Check CA_TLS_CERT, DC_HOST_NAME "
         "and the certificate chain."),
        (("connection refused",),
         "The LDAPS connection was refused. Check DC_IP and port 636."),
        (("timed out",),
         "The LDAPS connection or TLS handshake timed out. Check connectivity to port 636."),
    )
    message = f"Schannel authentication failed ({type(exc).__name__})"
    for markers, hint in hints:
        if any(marker in detail for marker in markers):
            return f"{message}: {hint}"
    return message


def _base_dn(connection: Connection) -> str:
    """Read defaultNamingContext from the RootDSE over the bound connection."""
    found = connection.search(
        "", "(objectClass=*)", search_scope=BASE, attributes=["defaultNamingContext"]
    )
    if found:
        for entry in connection.response or []:
            values = entry.get("raw_attributes", {}).get("defaultNamingContext")
            if values:
                return str(values[0].decode("utf-8", "replace"))
    return ""


def _write_private(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
