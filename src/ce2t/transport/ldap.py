from __future__ import annotations

import re
import ssl
import struct
from collections.abc import Sequence
from contextlib import suppress
from typing import Any

from ldap3 import BASE, KERBEROS, NONE, NTLM, SASL, SIMPLE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import (
    LDAPCertificateError,
    LDAPException,
    LDAPOperationResult,
)
from ldap3.operation.bind import bind_operation
from ldap3.protocol.microsoft import security_descriptor_control

from ce2t.exceptions import TransportError
from ce2t.transport.auth import AuthMethod, ConnectionSettings, CredentialMaterial
from ce2t.transport.ccache import ldap_bind_token
from ce2t.transport.http_endpoint import channel_binding
from ce2t.transport.interfaces import RawDirectoryEntry

# The sub-code AD puts in a rejected bind's diagnostic message ("... data 775, v4f7c").
_AD_BIND_DATA = re.compile(r"\bdata ([0-9a-f]+)\b", re.IGNORECASE)
_AD_BIND_FAILURES = {
    "525": "user not found",
    "52e": "wrong user name or password",
    "530": "logon not permitted at this time",
    "531": "logon not permitted from this workstation",
    "532": "password expired",
    "533": "account disabled",
    "701": "account expired",
    "773": "password must be changed",
    "775": "account locked out",
}
# Kerberos protocol error codes; never include a KDC's raw diagnostic/token in logs.
_KERBEROS_FAILURES = {
    7: "LDAP service principal is unknown; check DC_HOST_NAME and DOMAIN",
    32: "Kerberos ticket has expired; obtain a fresh ccache",
    33: "Kerberos ticket is not yet valid; check the client and domain controller clocks",
    37: "Kerberos clock skew; synchronize the client and domain controller clocks",
    41: "Kerberos ticket cannot be decrypted by the service; check DC_HOST_NAME",
}


class _KerberosConnection(Connection):  # type: ignore[misc]
    """Use Impacket's portable Kerberos exchange inside ldap3's connection lifecycle."""

    def __init__(self, *args: Any, ccache: CredentialMaterial, **kwargs: Any) -> None:
        self._ccache: CredentialMaterial | None = ccache
        super().__init__(*args, **kwargs)

    def do_sasl_bind(self, controls: object) -> dict[str, Any]:
        self.sasl_in_progress = True
        try:
            if self._ccache is None:
                raise TransportError("Kerberos credentials have been cleared; reconnect")
            binding = (channel_binding(self.socket.getpeercert(binary_form=True))
                       if self.server.ssl else b"\0" * 16)
            token, verify = ldap_bind_token(
                self._ccache.secret, self.sasl_credentials[0], self.server.host, binding,
            )
            # GSSAPI selects this adapter in ldap3; AD's wire mechanism is GSS-SPNEGO.
            request = bind_operation(self.version, SASL, None, None, "GSS-SPNEGO", token)
            self.post_send_single_response(self.send("bindRequest", request, controls))
            result = dict(self.result)
            if result["result"] == 0:
                verify(result.get("saslCreds", b""))
            elif result["result"] == 14:
                raise TransportError("Unexpected continuation of Kerberos SPNEGO negotiation")
            return result
        finally:
            self._ccache = None
            self.sasl_in_progress = False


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
        connection, self._connection = self._connection, None
        if connection is not None:
            # The peer may already have reset the socket; the session is over either way.
            _safe_unbind(connection)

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
    connection_type = (
        _KerberosConnection if credentials.method is AuthMethod.KERBEROS else Connection
    )
    connection = connection_type(
        server,
        auto_referrals=False,
        check_names=False,
        read_only=read_only,
        raise_exceptions=True,
        receive_timeout=max(1, int(settings.connect_timeout)),
        **_auth_arguments(settings, credentials),
    )
    try:
        connection.open()
        if not connection.bind():
            _safe_unbind(connection)
            raise TransportError("LDAP bind was rejected")
    except Exception as exc:
        _safe_unbind(connection)
        # Impacket and ASN.1 parsing have their own exception types.
        if isinstance(exc, TransportError) or (
            credentials.method is not AuthMethod.KERBEROS
            and not isinstance(exc, (LDAPException, OSError, struct.error))
        ):
            raise
        protocol = "LDAPS" if settings.use_ldaps else "LDAP"
        raise TransportError(
            f"{protocol} connection failed ({_failure_reason(exc)}); "
            "credentials were not logged"
        ) from exc
    except BaseException:
        _safe_unbind(connection)
        raise
    finally:
        connection.password = None
        if credentials.method is AuthMethod.KERBEROS:
            connection._ccache = None
    return connection


def read_root_dse(settings: ConnectionSettings) -> RawDirectoryEntry:
    """Read RootDSE anonymously from DC_IP without certificate validation.

    The result is unauthenticated: a verified connection never takes its host name from it.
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
        raise TransportError(f"RootDSE read failed ({_failure_reason(exc)})") from exc
    finally:
        _safe_unbind(connection)
    if result is None:
        raise TransportError("RootDSE returned no entry")
    return RawDirectoryEntry(
        dn="",
        attributes=dict(result.get("attributes", {})),
        raw_attributes=dict(result.get("raw_attributes", {})),
    )


def _failure_reason(exc: Exception) -> str:
    """Name why a connection failed from structured fields, never the exception text."""
    from impacket.krb5.kerberosv5 import KerberosError

    if isinstance(exc, KerberosError):
        code = exc.getErrorCode()
        reason = _KERBEROS_FAILURES.get(code, "Kerberos request rejected")
        return f"{reason} (Kerberos code {code})"
    if isinstance(exc, LDAPOperationResult):
        description = exc.description or exc.__class__.__name__
        code = _AD_BIND_DATA.search(str(exc.message))
        meaning = _AD_BIND_FAILURES.get(code[1].lower()) if code else None
        return f"{description}: {meaning} (AD code {code[1]})" if code and meaning else description
    if isinstance(exc, LDAPCertificateError):
        return "certificate does not match DC_IP or DC_HOST_NAME"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "certificate is not trusted"
    if isinstance(exc, TimeoutError):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    return exc.__class__.__name__


def _safe_unbind(connection: Connection) -> None:
    with suppress(LDAPException, OSError):
        connection.unbind()


def _auth_arguments(
    settings: ConnectionSettings, credentials: CredentialMaterial
) -> dict[str, Any]:
    """ldap3 Connection authentication kwargs for the selected method.

    The Kerberos adapter keeps the cache outside ldap3's logged connection fields.
    The service uses DC_HOST_NAME; both the LDAP socket and KDC use DC_IP.
    """
    if credentials.method is AuthMethod.KERBEROS:
        if not settings.dc_host_name.strip():
            raise TransportError("Kerberos authentication requires DC_HOST_NAME")
        return {
            "authentication": SASL,
            "sasl_mechanism": KERBEROS,
            "sasl_credentials": (settings.dc_host_name,),
            "user": f"{credentials.username}@{settings.domain.upper()}",
            "ccache": credentials,
        }
    username = credentials.username.strip()
    if credentials.method is AuthMethod.PASSWORD:
        bind_user = username if "@" in username else f"{username}@{settings.domain}"
        return {"authentication": SIMPLE, "user": bind_user, "password": credentials.secret}

    account = username.split("@", 1)[0]
    netbios_domain = settings.domain.split(".", 1)[0].upper()
    return {
        "authentication": NTLM,
        "user": f"{netbios_domain}\\{account}",
        "password": credentials.secret,
    }
