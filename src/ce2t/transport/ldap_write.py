from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import suppress
from types import TracebackType
from uuid import UUID

from ldap3 import BASE, MODIFY_REPLACE, Connection
from ldap3.core.exceptions import (
    LDAPEntryAlreadyExistsResult,
    LDAPException,
    LDAPNoSuchObjectResult,
)

from ce2t.exceptions import ObjectExistsError, ObjectMissingError, TransportError
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.ldap import open_connection

# Attribute values to write, or None to remove an attribute that was originally absent.
AttributeValues = tuple[str, ...] | None
# Values of a new object: octet-string attributes carry bytes, the rest text.
NewObjectValues = Mapping[str, Sequence[str | bytes]]


class Ldap3DirectoryWriter:
    """Reads, replaces, creates and deletes single directory objects over a bind."""

    def __init__(self, settings: ConnectionSettings, credentials: CredentialMaterial) -> None:
        self._settings = settings
        self._credentials = credentials
        self._connection: Connection | None = None

    def open(self) -> None:
        self._connection = open_connection(self._settings, self._credentials, read_only=False)

    def close(self) -> None:
        if self._connection is not None:
            with suppress(LDAPException, OSError):
                self._connection.unbind()
            self._connection = None

    def __enter__(self) -> Ldap3DirectoryWriter:
        self.open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def read(self, dn: str, attributes: Sequence[str]) -> dict[str, tuple[str, ...]]:
        """Return the present values of the named attributes; absent ones are left out."""
        connection = self._require_connection()
        try:
            connection.search(
                search_base=dn,
                search_filter="(objectClass=*)",
                search_scope=BASE,
                attributes=list(attributes),
            )
            entries = [
                item for item in connection.response if item.get("type") == "searchResEntry"
            ]
        except (LDAPException, OSError) as exc:
            raise TransportError(
                f"Reading current values failed ({exc.__class__.__name__}) for {dn}"
            ) from exc
        if not entries:
            raise TransportError(f"The directory returned no object for {dn}")
        raw = dict(entries[0].get("raw_attributes", {}))
        values: dict[str, tuple[str, ...]] = {}
        for name in attributes:
            present = raw.get(name) or raw.get(name.lower()) or ()
            if not present:
                continue
            values[name] = tuple(_decode(name, item) for item in present)
        return values

    def object_guid(self, dn: str) -> str:
        """Return the objectGUID of the object at dn: its identity across renames."""
        connection = self._require_connection()
        try:
            connection.search(
                search_base=dn,
                search_filter="(objectClass=*)",
                search_scope=BASE,
                attributes=["objectGUID"],
            )
            entries = [
                item for item in connection.response if item.get("type") == "searchResEntry"
            ]
        except LDAPNoSuchObjectResult as exc:
            raise ObjectMissingError(f"{dn} does not exist") from exc
        except (LDAPException, OSError) as exc:
            raise TransportError(
                f"Reading objectGUID failed ({exc.__class__.__name__}) for {dn}"
            ) from exc
        values = dict(entries[0].get("raw_attributes", {})).get("objectGUID") if entries else None
        if not values or len(values[0]) != 16:
            raise TransportError(f"The directory returned no objectGUID for {dn}")
        return str(UUID(bytes_le=bytes(values[0])))

    def replace(self, dn: str, changes: Mapping[str, AttributeValues]) -> None:
        """Replace each named attribute with the given values, or remove it for None."""
        if not changes:
            return
        connection = self._require_connection()
        # REPLACE with no values removes the attribute and also succeeds when it is
        # already absent, so retrying restoration does not abort the other changes.
        modifications: dict[str, list[tuple[str, list[str]]]] = {
            name: [(MODIFY_REPLACE, list(values) if values is not None else [])]
            for name, values in changes.items()
        }
        try:
            connection.modify(dn, modifications)
        except (LDAPException, OSError) as exc:
            raise TransportError(
                f"Writing {', '.join(sorted(changes))} failed "
                f"({exc.__class__.__name__}) on {dn}"
            ) from exc

    def add(self, dn: str, attributes: NewObjectValues) -> None:
        """Create one object with the given attributes, including objectClass."""
        connection = self._require_connection()
        try:
            connection.add(dn, attributes=dict(attributes))
        except LDAPEntryAlreadyExistsResult as exc:
            # Nothing was created: the caller must not record anything to undo.
            raise ObjectExistsError(f"{dn} already exists") from exc
        except (LDAPException, OSError) as exc:
            raise TransportError(
                f"Creating {dn} failed ({exc.__class__.__name__})"
            ) from exc

    def delete(self, dn: str) -> None:
        """Remove one object, named by its DN or as <GUID=objectGUID>."""
        connection = self._require_connection()
        try:
            connection.delete(dn)
        except LDAPNoSuchObjectResult as exc:
            # Already gone: the caller decides whether that satisfies its record.
            raise ObjectMissingError(f"{dn} does not exist") from exc
        except (LDAPException, OSError) as exc:
            raise TransportError(
                f"Deleting {dn} failed ({exc.__class__.__name__})"
            ) from exc

    def _require_connection(self) -> Connection:
        if self._connection is None or not self._connection.bound:
            raise TransportError("No authenticated LDAP session for directory modification")
        return self._connection


def _decode(name: str, value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TransportError(
            f"{name} holds a value that is not UTF-8 text; it cannot be modified and "
            "restored faithfully"
        ) from exc
