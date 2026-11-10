"""Resolve a collected CA and the operator's matching address override."""
from __future__ import annotations

from ce2t.application.contract import ModuleRunContext
from ce2t.exceptions import ConfigurationError
from ce2t.models import CertificateAuthority


def workspace_authority(context: ModuleRunContext, name: str) -> CertificateAuthority:
    snapshot = context.workspace.latest_snapshot()
    authorities = snapshot.certificate_authorities if snapshot is not None else ()
    authority = next(
        (item for item in authorities if item.name.casefold() == name.casefold()), None
    )
    if authority is None:
        known = ", ".join(sorted(item.name for item in authorities)) or "<none collected>"
        raise ConfigurationError(f"CA {name} is not in the workspace; collected: {known}")
    return authority


def authority_address(context: ModuleRunContext, authority: CertificateAuthority) -> str:
    hosts = [item.strip().casefold() for item in context.ca_server.split(",") if item.strip()]
    addresses = [item.strip() for item in context.ca_address.split(",") if item.strip()]
    overrides = dict(zip(hosts, addresses, strict=False))
    return overrides.get(authority.dns_host_name.casefold(), "")
