from __future__ import annotations

from dataclasses import dataclass

from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.security_descriptor import SecurityDescriptor


@dataclass(frozen=True, slots=True)
class CertificateAuthority:
    stable_id: str
    name: str
    dns_host_name: str
    distinguished_name: str
    published_template_names: tuple[str, ...]
    ca_certificate_dn: str = ""
    enrollment_server_values: tuple[str, ...] = ()
    security_descriptor: SecurityDescriptor | None = None
    service_policy: CAServicePolicy | None = None


@dataclass(frozen=True, slots=True)
class TemplatePublication:
    ca_id: str
    template_id: str
