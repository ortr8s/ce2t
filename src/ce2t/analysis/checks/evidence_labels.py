from __future__ import annotations

from collections.abc import Iterable

from ce2t.analysis.checks.template_exposure import low_privileged_principals
from ce2t.models import CollectionSnapshot
from ce2t.models.constants import APPLICATION_POLICY_NAMES


def policy_labels(oids: Iterable[str]) -> str:
    """'Name (OID)' labels, one per line ending in a comma; unknown OIDs stay bare."""
    return ",\n".join(
        f"{APPLICATION_POLICY_NAMES[oid]} ({oid})" if oid in APPLICATION_POLICY_NAMES else oid
        for oid in oids
    )


def principal_labels(snapshot: CollectionSnapshot, sids: Iterable[str]) -> str:
    """'Name (SID)' labels, one per line ending in a comma; unknown SIDs stay bare."""
    names = {
        principal.sid.upper(): principal.name
        for principal in (
            *low_privileged_principals(snapshot),
            *snapshot.principals,
            snapshot.current_principal,
        )
        if principal.name
    }
    return ",\n".join(
        f"{names[sid.upper()]} ({sid})" if sid.upper() in names else sid for sid in sids
    )
