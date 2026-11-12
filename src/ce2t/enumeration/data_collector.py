from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import UTC, datetime

from ce2t.enumeration.certificate_services import (
    CertificateAuthorityEnumerator,
    CertificateTemplateEnumerator,
    PKIObjectEnumerator,
)
from ce2t.enumeration.endpoint_detector import EnrollmentEndpointDetector
from ce2t.enumeration.environment_detector import EnvironmentDetector
from ce2t.enumeration.principal_resolver import PrincipalResolver
from ce2t.exceptions import CollectionError, ConfigurationError, TransportError
from ce2t.models import (
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    PKIObject,
    Principal,
    SecurityDescriptor,
    TemplatePublication,
)
from ce2t.transport.interfaces import DirectoryTransport


class DataCollector:
    """Internal orchestrator for reusable read-only collection services."""

    def __init__(
        self, directory: DirectoryTransport, domain: str, username: str, ca_host: str = ""
    ) -> None:
        self._directory = directory
        self._domain_name = domain
        self._username = username
        self._ca_host = ca_host.strip()

    def collect_all(self) -> CollectionSnapshot:
        errors: list[str] = []
        domain = EnvironmentDetector(self._directory, self._domain_name).detect()
        principal_resolver = PrincipalResolver(self._directory, domain)
        current_principal, principal_errors = principal_resolver.resolve_current(
            self._username, require_token_groups=True
        )
        errors.extend(principal_errors)

        authorities, authority_errors = CertificateAuthorityEnumerator(self._directory).collect(
            domain.configuration_naming_context
        )
        errors.extend(authority_errors)
        authorities = self._assessed_authority(authorities)
        templates, template_errors = CertificateTemplateEnumerator(self._directory).collect(
            domain.configuration_naming_context
        )
        errors.extend(template_errors)
        pki_objects, pki_errors = PKIObjectEnumerator(self._directory).collect(
            domain.configuration_naming_context
        )
        errors.extend(pki_errors)
        domain = replace(domain, adcs_present=bool(authorities))

        publications = self._build_publications(authorities, templates)
        endpoints, endpoint_errors = EnrollmentEndpointDetector().detect(authorities)
        errors.extend(endpoint_errors)

        acl_sids = self._acl_principal_sids(authorities, templates, pki_objects)
        resolved_principals, resolution_errors = principal_resolver.resolve_many(acl_sids)
        errors.extend(resolution_errors)
        membership_principals = principal_resolver.expand_group_membership(current_principal)
        link_principals, link_errors = self._resolve_group_links(principal_resolver, pki_objects)
        errors.extend(link_errors)
        errors.extend(principal_resolver.collection_errors)
        principals = self._unique_principals(
            current_principal, resolved_principals + membership_principals + link_principals
        )
        authorities, templates, pki_objects = self._enrich_acl_principal_names(
            authorities, templates, pki_objects, principals
        )

        return CollectionSnapshot(
            scan_id=str(uuid.uuid4()),
            captured_at=datetime.now(UTC),
            domain=domain,
            certificate_authorities=authorities,
            certificate_templates=templates,
            publications=publications,
            current_principal=current_principal,
            complete=not errors,
            principals=principals,
            enrollment_endpoints=endpoints,
            collection_errors=tuple(errors),
            pki_objects=pki_objects,
        )

    def _assessed_authority(
        self, authorities: tuple[CertificateAuthority, ...]
    ) -> tuple[CertificateAuthority, ...]:
        """A scan assesses one CA: the one CA_HOST_NAME names, or the only one published."""
        chosen = authorities
        if self._ca_host:
            chosen = tuple(
                item
                for item in authorities
                if item.dns_host_name.casefold() == self._ca_host.casefold()
            )
        if len(chosen) > 1 or (self._ca_host and not chosen):
            published = ", ".join(
                f"{item.name} ({item.dns_host_name})" for item in authorities
            ) or "<none>"
            raise ConfigurationError(
                f"Set CA_HOST_NAME to the one CA to assess; published: {published}"
            )
        return chosen

    @staticmethod
    def _build_publications(
        authorities: tuple[CertificateAuthority, ...],
        templates: tuple[CertificateTemplate, ...],
    ) -> tuple[TemplatePublication, ...]:
        by_name = {template.name.casefold(): template for template in templates}
        publications: list[TemplatePublication] = []
        for authority in authorities:
            for template_name in authority.published_template_names:
                template = by_name.get(template_name.casefold())
                if template is not None:
                    publications.append(
                        TemplatePublication(
                            ca_id=authority.stable_id,
                            template_id=template.stable_id,
                        )
                    )
        return tuple(sorted(publications, key=lambda item: (item.ca_id, item.template_id)))

    @staticmethod
    def _acl_principal_sids(
        authorities: tuple[CertificateAuthority, ...],
        templates: tuple[CertificateTemplate, ...],
        pki_objects: tuple[PKIObject, ...],
    ) -> set[str]:
        descriptors = [authority.security_descriptor for authority in authorities]
        descriptors.extend(template.security_descriptor for template in templates)
        descriptors.extend(item.security_descriptor for item in pki_objects)
        sids: set[str] = set()
        for descriptor in descriptors:
            if descriptor is None:
                continue
            if descriptor.owner_sid:
                sids.add(descriptor.owner_sid)
            sids.update(ace.principal_sid for ace in descriptor.dacl)
        return sids

    @staticmethod
    def _resolve_group_links(
        resolver: PrincipalResolver, pki_objects: tuple[PKIObject, ...]
    ) -> tuple[tuple[Principal, ...], tuple[str, ...]]:
        """Resolve groups linked to issuance policies through msDS-OIDToGroupLink."""
        principals: list[Principal] = []
        errors: list[str] = []
        links = {item.group_link_dn for item in pki_objects if item.group_link_dn}
        for distinguished_name in sorted(links, key=str.casefold):
            try:
                principal = resolver.resolve_dn(distinguished_name)
            except (CollectionError, TransportError):
                errors.append(
                    f"Issuance policy linked group could not be resolved: {distinguished_name}"
                )
                continue
            if principal is not None:
                principals.append(principal)
        return tuple(principals), tuple(errors)

    @staticmethod
    def _unique_principals(
        current: Principal, resolved: tuple[Principal, ...]
    ) -> tuple[Principal, ...]:
        by_sid = {principal.sid.upper(): principal for principal in resolved}
        by_sid[current.sid.upper()] = current
        return tuple(by_sid[sid] for sid in sorted(by_sid))

    @staticmethod
    def _enrich_acl_principal_names(
        authorities: tuple[CertificateAuthority, ...],
        templates: tuple[CertificateTemplate, ...],
        pki_objects: tuple[PKIObject, ...],
        principals: tuple[Principal, ...],
    ) -> tuple[
        tuple[CertificateAuthority, ...], tuple[CertificateTemplate, ...], tuple[PKIObject, ...]
    ]:
        names = {principal.sid.upper(): principal.name for principal in principals}

        def enrich(descriptor: SecurityDescriptor | None) -> SecurityDescriptor | None:
            if descriptor is None:
                return None
            dacl = tuple(
                replace(
                    ace,
                    principal_name=names.get(ace.principal_sid.upper()),
                )
                if ace.principal_name is None
                else ace
                for ace in descriptor.dacl
            )
            return replace(descriptor, dacl=dacl)

        enriched_authorities = tuple(
            replace(
                authority,
                security_descriptor=enrich(authority.security_descriptor),
            )
            for authority in authorities
        )
        enriched_templates = tuple(
            replace(template, security_descriptor=enrich(template.security_descriptor))
            for template in templates
        )
        enriched_pki_objects = tuple(
            replace(item, security_descriptor=enrich(item.security_descriptor))
            for item in pki_objects
        )
        return enriched_authorities, enriched_templates, enriched_pki_objects
