from __future__ import annotations

import ssl
import struct
from collections.abc import Sequence
from contextlib import suppress

from ldap3 import BASE, NONE, NTLM, SIMPLE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.protocol.microsoft import security_descriptor_control

from ce2t.exceptions import TransportError
from ce2t.transport.auth import AuthMethod, ConnectionSettings, CredentialMaterial
from ce2t.transport.interfaces import RawDirectoryEntry


class Ldap3DirectoryTransport:
    """Read-only LDAP adapter with explicit TLS verification policy."""

    def __init__(self, settings: ConnectionSettings, credentials: CredentialMaterial) -> None:
        self._settings = settings
        self._credentials = credentials
        self._connection: Connection | None = None

    @property
    def connected(self) -> bool:
        return bool(self._connection and self._connection.bound)

    @property
    def security_summary(self) -> str:
        if not self._settings.use_ldaps:
            return "LDAP (UNENCRYPTED)"
        verification = "verified" if self._settings.verify_tls else "UNVERIFIED"
        return f"LDAPS ({verification} TLS)"

    def connect(self) -> None:
        self._connection = open_connection(self._settings, self._credentials, read_only=True)

    def close(self) -> None:
        if self._connection is not None:
            self._connection.unbind()
            self._connection = None

    def search(
        self,
        base: str,
        ldap_filter: str,
        attributes: Sequence[str],
        *,
        scope: str = "SUBTREE",
        security_descriptor_flags: int | None = None,
    ) -> list[RawDirectoryEntry]:
        connection = self._require_connection()
        if scope == "BASE":
            search_scope = BASE
        elif scope == "SUBTREE":
            search_scope = SUBTREE
        else:
            raise TransportError(f"Unsupported LDAP search scope: {scope}")
        controls = None
        if security_descriptor_flags is not None:
            controls = security_descriptor_control(
                criticality=True, sdflags=security_descriptor_flags
            )
        try:
            if search_scope == BASE:
                # Active Directory can reject the paged-results control on
                # RootDSE and other base-object searches.
                connection.search(
                    search_base=base,
                    search_filter=ldap_filter,
                    search_scope=search_scope,
                    attributes=list(attributes),
                    controls=controls,
                )
                results = connection.response
            else:
                results = connection.extend.standard.paged_search(
                    search_base=base,
                    search_filter=ldap_filter,
                    search_scope=search_scope,
                    attributes=list(attributes),
                    controls=controls,
                    paged_size=self._settings.page_size,
                    paged_criticality=True,
                    generator=True,
                )
            entries: list[RawDirectoryEntry] = []
            for result in results:
                if result.get("type") != "searchResEntry":
                    continue
                entries.append(
                    RawDirectoryEntry(
                        dn=str(result["dn"]),
                        attributes=dict(result.get("attributes", {})),
                        raw_attributes=dict(result.get("raw_attributes", {})),
                    )
                )
            return entries
        except (LDAPException, OSError) as exc:
            raise TransportError(
                f"LDAP search failed ({exc.__class__.__name__}) for an allowlisted base"
            ) from exc

    def _require_connection(self) -> Connection:
        if self._connection is None or not self._connection.bound:
            raise TransportError("No authenticated LDAP session")
        return self._connection

    def __enter__(self) -> Ldap3DirectoryTransport:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def open_connection(
    settings: ConnectionSettings, credentials: CredentialMaterial, *, read_only: bool
) -> Connection:
    """Bind to the DC under the configured TLS policy. Writes need read_only=False."""
    settings.validate()
    tls = None
    if settings.use_ldaps:
        validation = ssl.CERT_REQUIRED if settings.verify_tls else ssl.CERT_NONE
        tls = Tls(
            validate=validation,
            version=ssl.PROTOCOL_TLS_CLIENT,
            ca_certs_file=str(settings.ca_file) if settings.ca_file else None,
            valid_names=[settings.dc_host_name],
            sni=settings.dc_host_name,
        )
    server = Server(
        settings.dc_ip,
        port=636 if settings.use_ldaps else 389,
        use_ssl=settings.use_ldaps,
        tls=tls,
        connect_timeout=settings.connect_timeout,
        get_info=NONE,
    )
    authentication, bind_user = _bind_identity(settings, credentials)
    connection = Connection(
        server,
        user=bind_user,
        password=credentials.secret,
        authentication=authentication,
        auto_referrals=False,
        check_names=False,
        read_only=read_only,
        raise_exceptions=True,
        receive_timeout=max(1, int(settings.connect_timeout)),
    )
    try:
        connection.open()
        if not connection.bind():
            _safe_unbind(connection)
            raise TransportError("LDAP bind was rejected")
    except (LDAPException, OSError, ssl.SSLError, struct.error) as exc:
        _safe_unbind(connection)
        protocol = "LDAPS" if settings.use_ldaps else "LDAP"
        raise TransportError(
            f"{protocol} connection failed ({exc.__class__.__name__}); "
            "credentials were not logged"
        ) from exc
    finally:
        connection.password = None
    return connection


def read_root_dse(settings: ConnectionSettings) -> RawDirectoryEntry:
    """Read RootDSE from DC_IP anonymously, before any credentials are sent.

    The certificate is not validated here because the DC host name is not known yet;
    the authenticated connection validates it against the name learned here.
    """
    tls = (
        Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLS_CLIENT)
        if settings.use_ldaps
        else None
    )
    server = Server(
        settings.dc_ip,
        port=636 if settings.use_ldaps else 389,
        use_ssl=settings.use_ldaps,
        tls=tls,
        connect_timeout=settings.connect_timeout,
        get_info=NONE,
    )
    connection = Connection(
        server,
        auto_referrals=False,
        check_names=False,
        read_only=True,
        raise_exceptions=True,
        receive_timeout=max(1, int(settings.connect_timeout)),
    )
    try:
        connection.open()
        connection.search(
            search_base="",
            search_filter="(objectClass=*)",
            search_scope=BASE,
            attributes=["dnsHostName", "defaultNamingContext"],
        )
        result = next(
            (item for item in connection.response if item.get("type") == "searchResEntry"),
            None,
        )
    except (LDAPException, OSError, ssl.SSLError, struct.error) as exc:
        raise TransportError(f"RootDSE read failed ({exc.__class__.__name__})") from exc
    finally:
        _safe_unbind(connection)
    if result is None:
        raise TransportError("RootDSE returned no entry")
    return RawDirectoryEntry(
        dn="",
        attributes=dict(result.get("attributes", {})),
        raw_attributes=dict(result.get("raw_attributes", {})),
    )


def _safe_unbind(connection: Connection) -> None:
    with suppress(LDAPException, OSError):
        connection.unbind()


def _bind_identity(
    settings: ConnectionSettings, credentials: CredentialMaterial
) -> tuple[str, str]:
    """Normalize a UPN or bare sAMAccountName for the selected ldap3 bind mode."""
    username = credentials.username.strip()
    if credentials.method is AuthMethod.PASSWORD:
        bind_user = username if "@" in username else f"{username}@{settings.domain}"
        return SIMPLE, bind_user

    account = username.split("@", 1)[0]
    netbios_domain = settings.domain.split(".", 1)[0].upper()
    return NTLM, f"{netbios_domain}\\{account}"
