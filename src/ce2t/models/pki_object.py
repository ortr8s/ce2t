from __future__ import annotations

from dataclasses import dataclass

from ce2t.models.security_descriptor import SecurityDescriptor


@dataclass(frozen=True, slots=True)
class PKIObject:
    """A directory object under CN=Public Key Services other than templates and CAs."""

    stable_id: str
    name: str
    distinguished_name: str
    object_class: str
    security_descriptor: SecurityDescriptor | None
    oid: str = ""
    group_link_dn: str = ""
