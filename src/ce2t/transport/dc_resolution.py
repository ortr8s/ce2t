"""Complete unset domain controller settings through the system resolver (hosts file, then DNS)."""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import replace

from ce2t.exceptions import ConfigurationError
from ce2t.transport.auth import ConnectionSettings


def resolve_domain_controller(
    settings: ConnectionSettings,
) -> tuple[ConnectionSettings, tuple[str, ...]]:
    """Fill DC_IP, DC_HOST_NAME and DOMAIN the operator left unset; explicit values win."""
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
    else:
        ip = _address(host)
        notes.append(f"DC_IP resolved from {host}: {ip}")
    # The host name only serves LDAPS certificate validation and deriving the domain.
    if not host and (settings.use_ldaps or not domain):
        host = _ptr_name(ip)
        if host:
            notes.append(f"DC_HOST_NAME from PTR record of {ip}: {host}")
        elif settings.use_ldaps:
            raise ConfigurationError(
                f"No PTR record for {ip}; set DC_HOST_NAME for LDAPS certificate validation"
            )
    if not domain:
        if "." not in host:
            source = f"host name {host}" if host else f"a PTR record of {ip}"
            raise ConfigurationError(f"DOMAIN cannot be derived from {source}; set DOMAIN")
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


def _ptr_name(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0].rstrip(".")
    except OSError:
        return ""
