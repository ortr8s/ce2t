from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ce2t.models.ca import CertificateAuthority, TemplatePublication
from ce2t.models.principal import Principal
from ce2t.models.template import CertificateTemplate


@dataclass(frozen=True, slots=True)
class DomainInfo:
    dns_name: str
    default_naming_context: str
    configuration_naming_context: str
    domain_sid: str
    source_dc: str


@dataclass(frozen=True, slots=True)
class CollectionSnapshot:
    scan_id: str
    captured_at: datetime
    domain: DomainInfo
    certificate_authorities: tuple[CertificateAuthority, ...]
    certificate_templates: tuple[CertificateTemplate, ...]
    publications: tuple[TemplatePublication, ...]
    current_principal: Principal
    complete: bool
    collection_errors: tuple[str, ...] = ()
