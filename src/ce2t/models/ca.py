from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CertificateAuthority:
    stable_id: str
    name: str
    dns_host_name: str
    distinguished_name: str
    published_template_names: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TemplatePublication:
    ca_id: str
    template_id: str
