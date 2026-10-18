from __future__ import annotations

from dataclasses import replace

from ce2t.models import (
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    PKIObject,
    Principal,
    PrincipalType,
    SecurityDescriptor,
)
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    BUILTIN_USERS_SID,
    DOMAIN_COMPUTERS_RID,
    DOMAIN_USERS_RID,
    EVERYONE_SID,
    WELL_KNOWN_PRINCIPAL_NAMES,
)


def low_privileged_enrollers(
    snapshot: CollectionSnapshot, descriptor: SecurityDescriptor
) -> tuple[Principal, ...]:
    return tuple(
        principal
        for principal in low_privileged_principals(snapshot)
        if descriptor.can_enroll(principal.token_sids)
    )


def low_privileged_principals(snapshot: CollectionSnapshot) -> tuple[Principal, ...]:
    """Known principals plus representative authenticated members of broad groups."""
    broad = {
        sid: WELL_KNOWN_PRINCIPAL_NAMES[sid]
        for sid in (EVERYONE_SID, AUTHENTICATED_USERS_SID, BUILTIN_USERS_SID)
    }
    if snapshot.domain.domain_sid:
        broad[f"{snapshot.domain.domain_sid}-{DOMAIN_USERS_RID}"] = "Domain Users"
        broad[f"{snapshot.domain.domain_sid}-{DOMAIN_COMPUTERS_RID}"] = "Domain Computers"
    principals = {
        sid: Principal(
            sid=sid,
            name=name,
            distinguished_name="",
            principal_type=PrincipalType.GROUP,
            token_sids=frozenset({sid, EVERYONE_SID, AUTHENTICATED_USERS_SID}),
            privileged=False,
        )
        for sid, name in broad.items()
    }
    for principal in (*snapshot.principals, snapshot.current_principal):
        if principal.sid.upper() in broad:
            principal = replace(
                principal,
                token_sids=principal.token_sids | {EVERYONE_SID, AUTHENTICATED_USERS_SID},
            )
        principals[principal.sid.upper()] = principal
    return tuple(principals[sid] for sid in sorted(principals) if principals[sid].low_privileged)


def template_by_dn(
    snapshot: CollectionSnapshot, distinguished_name: str
) -> CertificateTemplate | None:
    return next(
        (
            template
            for template in snapshot.certificate_templates
            if template.distinguished_name.casefold() == distinguished_name.casefold()
        ),
        None,
    )


def pki_directory_objects(snapshot: CollectionSnapshot) -> tuple[PKIObject, ...]:
    """PKI configuration objects plus the CA enrollment objects collected with the CAs."""
    authorities = tuple(
        PKIObject(
            stable_id=authority.stable_id,
            name=authority.name,
            distinguished_name=authority.distinguished_name,
            object_class="pKIEnrollmentService",
            security_descriptor=authority.security_descriptor,
        )
        for authority in snapshot.certificate_authorities
    )
    return snapshot.pki_objects + authorities


def publishing_authorities(
    snapshot: CollectionSnapshot, template_id: str
) -> tuple[CertificateAuthority, ...]:
    """Enterprise CAs that publish the template, in the order their names sort."""
    published = published_ca_ids(snapshot, template_id)
    return tuple(
        sorted(
            (ca for ca in snapshot.certificate_authorities if ca.stable_id in published),
            key=lambda ca: ca.name,
        )
    )


def published_ca_names(snapshot: CollectionSnapshot, template_id: str) -> tuple[str, ...]:
    authority_names = {
        authority.stable_id: authority.name for authority in snapshot.certificate_authorities
    }
    return tuple(
        sorted(
            authority_names[publication.ca_id]
            for publication in snapshot.publications
            if publication.template_id == template_id and publication.ca_id in authority_names
        )
    )


def published_ca_ids(snapshot: CollectionSnapshot, template_id: str) -> frozenset[str]:
    return frozenset(
        publication.ca_id
        for publication in snapshot.publications
        if publication.template_id == template_id
    )


def shared_low_privileged_enrollers(
    snapshot: CollectionSnapshot, *templates: CertificateTemplate
) -> tuple[Principal, ...]:
    descriptors = tuple(template.security_descriptor for template in templates)
    if not descriptors or any(descriptor is None for descriptor in descriptors):
        return ()
    return tuple(
        principal
        for principal in low_privileged_principals(snapshot)
        if all(
            descriptor is not None and descriptor.can_enroll(principal.token_sids)
            for descriptor in descriptors
        )
    )
