from __future__ import annotations

from collections.abc import Iterable

from ce2t.models import CollectionSnapshot, Principal
from ce2t.models.constants import APPLICATION_POLICY_NAMES


def policy_labels(oids: Iterable[str]) -> str:
    """'Name (OID)' labels, one per line ending in a comma; unknown OIDs stay bare."""
    return ",\n".join(
        f"{APPLICATION_POLICY_NAMES[oid]} ({oid})" if oid in APPLICATION_POLICY_NAMES else oid
        for oid in oids
    )


def principal_labels(principals: Iterable[Principal]) -> str:
    """'Name (SID)' labels, one per line ending in a comma."""
    return ",\n".join(_principal_label(principal) for principal in principals)


def owner_label(snapshot: CollectionSnapshot, sid: str) -> str:
    """'Name (SID)' of a descriptor owner, or the bare SID when the snapshot does not name it."""
    owner = next(
        (
            principal
            for principal in (*snapshot.principals, snapshot.current_principal)
            if principal.sid.upper() == sid.upper()
        ),
        None,
    )
    return _principal_label(owner) if owner is not None else sid


def _principal_label(principal: Principal) -> str:
    return f"{principal.name} ({principal.sid})" if principal.name else principal.sid
