from __future__ import annotations

from ce2t.models import CollectionSnapshot, SecurityDescriptor
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    BUILTIN_USERS_SID,
    EVERYONE_SID,
)


def low_privileged_enrollment_sids(
    snapshot: CollectionSnapshot, descriptor: SecurityDescriptor
) -> tuple[str, ...]:
    broad_sids = {
        EVERYONE_SID,
        AUTHENTICATED_USERS_SID,
        BUILTIN_USERS_SID,
        f"{snapshot.domain.domain_sid}-513",
    }
    broad_sids.update(
        principal.sid for principal in snapshot.principals if principal.low_privileged
    )
    normalized = {sid.upper() for sid in broad_sids}
    return tuple(sorted(descriptor.allowed_enrollment_sids() & normalized))


def published_ca_names(
    snapshot: CollectionSnapshot, template_id: str
) -> tuple[str, ...]:
    authority_names = {
        authority.stable_id: authority.name
        for authority in snapshot.certificate_authorities
    }
    return tuple(
        sorted(
            authority_names[publication.ca_id]
            for publication in snapshot.publications
            if publication.template_id == template_id
            and publication.ca_id in authority_names
        )
    )
