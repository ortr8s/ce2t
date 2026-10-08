from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ce2t.models.ca import CertificateAuthority, TemplatePublication
from ce2t.models.endpoint import EnrollmentEndpoint
from ce2t.models.pki_object import PKIObject
from ce2t.models.principal import Principal
from ce2t.models.template import CertificateTemplate


@dataclass(frozen=True, slots=True)
class DomainInfo:
    dns_name: str
    default_naming_context: str
    configuration_naming_context: str
    domain_sid: str
    source_dc: str
    forest_name: str = ""
    root_domain_naming_context: str = ""
    adcs_present: bool = False
    strong_certificate_binding_enforcement: int | None = None
    certificate_mapping_methods: int | None = None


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
    principals: tuple[Principal, ...] = ()
    enrollment_endpoints: tuple[EnrollmentEndpoint, ...] = ()
    collection_errors: tuple[str, ...] = ()
    esc3_target: Principal | None = None
    esc3_target_attributes: tuple[tuple[str, str], ...] = ()
    esc3_verification_errors: tuple[str, ...] = ()
    pki_objects: tuple[PKIObject, ...] = ()
