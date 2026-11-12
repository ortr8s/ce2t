from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import replace

from ce2t.enumeration.normalization import dns_name_from_dn, string_value
from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.transport.auth import ConnectionSettings
from ce2t.transport.interfaces import RawDirectoryEntry
from ce2t.transport.ldap import read_root_dse


def resolve_domain_controller(
    settings: ConnectionSettings,
    root_dse_reader: Callable[[ConnectionSettings], RawDirectoryEntry] | None = None,
) -> tuple[ConnectionSettings, tuple[str, ...]]:
    """Fill unset DC_IP via the system resolver and DC_HOST_NAME/DOMAIN via RootDSE.

    Verified LDAPS never takes DC_HOST_NAME from RootDSE: the operator must supply it.
    """
    ip, host, domain = settings.dc_ip, settings.dc_host_name, settings.domain
    notes: list[str] = []
    if not ip and not host:
        raise ConfigurationError("Set DC_IP or DC_HOST_NAME")
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ConfigurationError(
                "DC_IP must be an IP address; set a host name as DC_HOST_NAME"
            ) from exc
        if not host and settings.use_ldaps and settings.verify_tls:
            # A name the server reports about itself cannot authenticate that server.
            raise ConfigurationError(
                "Set DC_HOST_NAME: with TLS_VERIFY true the LDAPS certificate is checked against "
                "a name you supply, not one the DC reports; or set TLS_VERIFY false"
            )
    else:
        ip = _address(host)
        notes.append(f"DC_IP resolved from {host}: {ip}")
    # Unverified LDAPS still needs a host name, and may take it from the DC.
    failure = ""
    if (not host and settings.use_ldaps) or not domain:
        try:
            root = (root_dse_reader or read_root_dse)(replace(settings, dc_ip=ip))
        except TransportError as exc:
            failure = str(exc)
        else:
            if not host:
                host = string_value(root.value("dnsHostName")).rstrip(".")
                if host:
                    notes.append(f"DC_HOST_NAME from RootDSE of {ip}: {host}")
            if not domain:
                domain = dns_name_from_dn(string_value(root.value("defaultNamingContext")))
                if domain:
                    notes.append(f"DOMAIN from RootDSE of {ip}: {domain}")
    reason = f" ({failure})" if failure else ""
    if not host and settings.use_ldaps:
        raise ConfigurationError(
            f"DC host name could not be read from {ip}{reason}; set DC_HOST_NAME"
        )
    if not domain:
        if "." not in host:
            raise ConfigurationError(f"DOMAIN could not be read from {ip}{reason}; set DOMAIN")
        domain = host.split(".", 1)[1]
        notes.append(f"DOMAIN derived from {host}: {domain}")
    return replace(settings, dc_ip=ip, dc_host_name=host, domain=domain), tuple(notes)


def _address(host: str) -> str:
    try:
        results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise ConfigurationError(
            f"DC_HOST_NAME {host} did not resolve through the system resolver; set DC_IP"
        ) from exc
    return str(results[0][4][0])
