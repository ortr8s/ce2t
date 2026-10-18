from __future__ import annotations

from collections.abc import Iterable

from ce2t.analysis.checks.template_exposure import low_privileged_principals
from ce2t.models import CollectionSnapshot
from ce2t.models.constants import (
    ANY_PURPOSE_OID,
    CERTIFICATE_REQUEST_AGENT_OID,
    CLIENT_AUTH_OID,
    PKINIT_CLIENT_AUTH_OID,
    SERVER_AUTH_OID,
    SMARTCARD_LOGON_OID,
)

# Windows display names of the application policies used by the built-in templates.
APPLICATION_POLICY_NAMES = {
    SERVER_AUTH_OID: "Server Authentication",
    CLIENT_AUTH_OID: "Client Authentication",
    "1.3.6.1.5.5.7.3.3": "Code Signing",
    "1.3.6.1.5.5.7.3.4": "Secure Email",
    "1.3.6.1.5.5.7.3.8": "Time Stamping",
    "1.3.6.1.5.5.7.3.9": "OCSP Signing",
    "1.3.6.1.5.5.8.2.2": "IP security IKE intermediate",
    PKINIT_CLIENT_AUTH_OID: "PKINIT Client Authentication",
    "1.3.6.1.5.2.3.5": "KDC Authentication",
    CERTIFICATE_REQUEST_AGENT_OID: "Certificate Request Agent",
    SMARTCARD_LOGON_OID: "Smart Card Logon",
    "1.3.6.1.4.1.311.10.3.1": "Microsoft Trust List Signing",
    "1.3.6.1.4.1.311.10.3.4": "Encrypting File System",
    "1.3.6.1.4.1.311.10.3.4.1": "File Recovery",
    "1.3.6.1.4.1.311.10.3.12": "Document Signing",
    "1.3.6.1.4.1.311.21.5": "Private Key Archival",
    "1.3.6.1.4.1.311.21.6": "Key Recovery Agent",
    "1.3.6.1.4.1.311.21.19": "Directory Service Email Replication",
    ANY_PURPOSE_OID: "Any Purpose",
}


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
