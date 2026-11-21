from __future__ import annotations

import re
import ssl
import struct
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import replace
from typing import Any

from ldap3 import BASE, KERBEROS, NONE, NTLM, SASL, SIMPLE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import (
    LDAPCertificateError,
    LDAPException,
    LDAPOperationResult,
    LDAPPackageUnavailableError,
)
from ldap3.protocol.microsoft import security_descriptor_control
from ldap3.protocol.sasl.sasl import send_sasl_negotiation

from ce2t.exceptions import TransportError
from ce2t.transport.auth import AuthMethod, ConnectionSettings, CredentialMaterial
from ce2t.transport.ccache import gssapi_cache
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
# MIT Kerberos minor status codes; keep messages static to avoid logging GSS tokens.
_KERBEROS_FAILURES = {
    -1765328230: "Kerberos realm is not configured; set KRB5_CONFIG or configure krb5.conf",
    -1765328228: "Cannot reach the KDC configured in krb5.conf",
    -1765328164: "Cannot resolve the KDC configured in krb5.conf",
    -1765328377: "LDAP service principal is unknown; check DC_HOST_NAME and DOMAIN",
    -1765328352: "Kerberos ticket has expired; obtain a fresh ccache",
    -1765328347: "Kerberos clock skew; synchronize the client and domain controller clocks",
}


class _KerberosConnection(Connection):  # type: ignore[misc]
    """Work around ldap3 2.9.1's bytes/text mismatch and exception-masking SASL abort."""

    def do_sasl_bind(self, controls: object) -> dict[str, Any]:
        import gssapi
        from ldap3.protocol.sasl.kerberos import get_channel_bindings

        credentials = gssapi.Credentials(
            name=gssapi.Name(self.user), usage="initiate", store=self.cred_store,
        )
        context = gssapi.SecurityContext(
            name=gssapi.Name(f"ldap@{self.sasl_credentials[0]}", gssapi.NameType.hostbased_service),
            mech=gssapi.MechType.kerberos, creds=credentials,
            channel_bindings=get_channel_bindings(self.socket),
        )
        self.sasl_in_progress = True
        try:
            token = None
            while True:
                outgoing = context.step(token)
                response = send_sasl_negotiation(self, controls, outgoing or b"")
                if response["result"] != 14:  # saslBindInProgress
                    raise TransportError("Kerberos SASL negotiation ended before layer selection")
                token = response["saslCreds"]
                if context.complete:
                    break
            # RFC 4752: one byte of supported layers and three bytes of maximum buffer size.
            layers = context.unwrap(token).message
            if len(layers) != 4 or (layers[0] == 1 and layers[1:] != b"\x00\x00\x00"):
                raise TransportError("Invalid Kerberos SASL security-layer response")
            if not layers[0] & 1:
                raise TransportError("LDAP requires SASL signing or sealing; use LDAPS")
            selection = context.wrap(b"\x01\x00\x00\x00", encrypt=False).message
            return dict(send_sasl_negotiation(self, controls, selection))
        finally:
            # open_connection closes failed binds; an abort bind can mask the original error.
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
    if credentials.method is AuthMethod.KERBEROS:
        with gssapi_cache(credentials.secret) as cache:
            # ldap3 includes cred_store in its repr/logs; only give it a cache name.
            return _open_connection(
                settings, replace(credentials, secret=cache), read_only=read_only,
            )
    return _open_connection(settings, credentials, read_only=read_only)


def _open_connection(
    settings: ConnectionSettings, credentials: CredentialMaterial, *, read_only: bool
) -> Connection:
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
        # GSSAPI raises its own exception types, including during credential acquisition.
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
    major, minor = getattr(exc, "maj_code", None), getattr(exc, "min_code", None)
    if isinstance(major, int) and isinstance(minor, int):
        signed_minor = (minor + 2**31) % 2**32 - 2**31
        reason = _KERBEROS_FAILURES.get(signed_minor, exc.__class__.__name__)
        return f"{reason} (GSSAPI major 0x{major:08x}, minor 0x{minor & 0xFFFFFFFF:08x})"
    if isinstance(exc, LDAPOperationResult):
        description = exc.description or exc.__class__.__name__
        code = _AD_BIND_DATA.search(str(exc.message))
        meaning = _AD_BIND_FAILURES.get(code[1].lower()) if code else None
        return f"{description}: {meaning} (AD code {code[1]})" if code and meaning else description
    if isinstance(exc, LDAPPackageUnavailableError):
        return "Kerberos bind needs the gssapi package, which is missing"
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
) -> dict[str, object]:
    """ldap3 Connection authentication kwargs for the selected method.

    Kerberos binds over SASL/GSSAPI: the ticket comes from the ccache at credentials.secret,
    and the service principal is ldap@DC_HOST_NAME since the socket is opened by DC_IP.
    """
    if credentials.method is AuthMethod.KERBEROS:
        # winkerberos uses Windows logon credentials instead of the supplied file.
        try:
            import gssapi  # noqa: F401
        except ImportError as exc:
            raise TransportError("Kerberos ccache authentication requires python-gssapi") from exc
        if not settings.dc_host_name.strip():
            raise TransportError("Kerberos authentication requires DC_HOST_NAME")
        return {
            "authentication": SASL,
            "sasl_mechanism": KERBEROS,
            "sasl_credentials": (settings.dc_host_name,),
            "user": f"{credentials.username}@{settings.domain.upper()}",
            "cred_store": {"ccache": credentials.secret},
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
