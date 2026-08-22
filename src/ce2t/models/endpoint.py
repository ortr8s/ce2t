from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class EndpointProtocol(StrEnum):
    HTTP = "http"
    HTTPS = "https"
    RPC = "rpc"


class EndpointAuthType(StrEnum):
    KERBEROS = "kerberos"
    USERNAME_PASSWORD = "username_password"  # noqa: S105 - auth mechanism name
    CLIENT_CERTIFICATE = "client_certificate"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class EnrollmentEndpoint:
    stable_id: str
    ca_id: str
    protocol: EndpointProtocol
    url: str
    source: str
    priority: int | None = None
    authentication: EndpointAuthType = EndpointAuthType.UNKNOWN
    renewal_only: bool = False
    reachable: bool | None = None
    ntlm_enabled: bool | None = None
    extended_protection: bool | None = None
    rpc_packet_privacy_required: bool | None = None
