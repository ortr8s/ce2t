from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.codecs.ca_templates import parse_templates
from ce2t.exceptions import WorkspaceError

MODIFICATION_STATES = frozenset({"planned", "applied", "restored", "restore_failed"})
# How the object was changed: attribute writes, or the object itself was created.
MODIFICATION_OPERATIONS = frozenset({"modify", "create"})


@dataclass(frozen=True, slots=True)
class DirectoryModification:
    """One recorded change to one directory object: attribute writes, or its creation.

    A creation records the new object's objectGUID in applied once the object exists.
    """

    id: int
    module_name: str
    distinguished_name: str
    object_name: str
    original: dict[str, tuple[str, ...] | None]
    applied: dict[str, tuple[str, ...] | None]
    state: str
    detail: str
    created_at: str
    operation: str = "modify"


@dataclass(frozen=True, slots=True)
class CAModification:
    """Original and intended CA property values, committed before RPC."""

    id: int
    module_name: str
    ca_id: str
    domain: str
    ca_name: str
    ca_host: str
    address: str
    actor_sid: str
    original: bytes
    applied: bytes
    state: str
    detail: str
    created_at: str
    operation: str = "GRANT_OFFICER"


def _modification_values(payload: str) -> dict[str, tuple[str, ...] | None]:
    stored = json.loads(payload)
    return {
        name: None if value is None else tuple(value) for name, value in stored.items()
    }


class ModificationJournal:
    """Recovery records for directory and CA changes; mixed into WorkspaceDatabase."""

    _connection: sqlite3.Connection

    def record_modification(
        self,
        module_name: str,
        distinguished_name: str,
        object_name: str,
        original: Mapping[str, tuple[str, ...] | None],
        applied: Mapping[str, tuple[str, ...] | None],
        operation: str = "modify",
    ) -> int:
        """Commit original values for recovery before attempting a directory write.

        A creation has no original values and is undone by deleting the object.
        """
        if operation not in MODIFICATION_OPERATIONS:
            raise WorkspaceError(f"Unknown modification operation: {operation}")
        try:
            with self._connection:
                cursor = self._connection.execute(
                    """
                    INSERT INTO directory_modifications(
                        module_name, distinguished_name, object_name, original_json,
                        applied_json, state, operation
                    ) VALUES (?, ?, ?, ?, ?, 'planned', ?)
                    """,
                    (
                        module_name,
                        distinguished_name,
                        object_name,
                        json.dumps({name: value for name, value in original.items()}),
                        json.dumps({name: value for name, value in applied.items()}),
                        operation,
                    ),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not record the planned directory modification") from exc
        return int(cursor.lastrowid or 0)

    def update_modification(
        self,
        modification_id: int,
        state: str,
        detail: str = "",
        applied: Mapping[str, tuple[str, ...] | None] | None = None,
    ) -> None:
        """Set the state; applied, when given, replaces the recorded applied values."""
        if state not in MODIFICATION_STATES:
            raise WorkspaceError(f"Unknown modification state: {state}")
        try:
            with self._connection:
                self._connection.execute(
                    """
                    UPDATE directory_modifications
                    SET state = ?, detail = ?, applied_json = COALESCE(?, applied_json),
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (
                        state,
                        detail,
                        None if applied is None else json.dumps(dict(applied)),
                        modification_id,
                    ),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not update the directory modification record") from exc

    def open_modifications(
        self, distinguished_name: str | None = None
    ) -> tuple[DirectoryModification, ...]:
        """Modifications that were applied, or may have been, and are not restored yet."""
        query = """
            SELECT id, module_name, distinguished_name, object_name, original_json,
                   applied_json, state, detail, created_at, operation
            FROM directory_modifications
            WHERE state IN ('planned', 'applied', 'restore_failed')
        """
        parameters: tuple[str, ...] = ()
        if distinguished_name is not None:
            query += " AND distinguished_name = ?"
            parameters = (distinguished_name,)
        rows = self._connection.execute(query + " ORDER BY id", parameters).fetchall()
        return tuple(
            DirectoryModification(
                id=row[0],
                module_name=row[1],
                distinguished_name=row[2],
                object_name=row[3],
                original=_modification_values(row[4]),
                applied=_modification_values(row[5]),
                state=row[6],
                detail=row[7],
                created_at=row[8],
                operation=row[9],
            )
            for row in rows
        )

    def record_ca_modification(
        self, *, module_name: str, ca_id: str, domain: str, ca_name: str,
        ca_host: str, address: str, actor_sid: str, original: bytes, applied: bytes,
        operation: str = "GRANT_OFFICER",
    ) -> CAModification:
        if operation == "GRANT_OFFICER":
            parse_policy_acl(original)
            parse_policy_acl(applied)
        elif operation == "PUBLISH_TEMPLATE":
            parse_templates(original)
            parse_templates(applied)
        else:
            raise WorkspaceError(f"Unknown CA operation: {operation}")
        try:
            with self._connection:
                cursor = self._connection.execute(
                    """
                    INSERT INTO ca_modifications(
                        module_name, ca_id, domain, ca_name, ca_host, address,
                        actor_sid, original, applied, state, operation
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'planned', ?)
                    """,
                    (module_name, ca_id, domain, ca_name, ca_host, address,
                     actor_sid, original, applied, operation),
                )
            return next(record for record in self.open_ca_modifications()
                        if record.id == cursor.lastrowid)
        except sqlite3.Error as exc:
            raise WorkspaceError(
                "Could not record CA modification; check for an open record on this CA"
            ) from exc

    def update_ca_modification(self, identifier: int, state: str, detail: str = "") -> None:
        if state not in MODIFICATION_STATES:
            raise WorkspaceError(f"Unknown modification state: {state}")
        try:
            with self._connection:
                self._connection.execute(
                    """UPDATE ca_modifications
                       SET state = ?, detail = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?""",
                    (state, detail, identifier),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not update the CA modification record") from exc

    def open_ca_modifications(self) -> tuple[CAModification, ...]:
        rows = self._connection.execute(
            """SELECT id, module_name, ca_id, domain, ca_name, ca_host, address,
                      actor_sid, original, applied, state, detail, created_at, operation
               FROM ca_modifications WHERE state != 'restored' ORDER BY id"""
        ).fetchall()
        return tuple(CAModification(*row) for row in rows)
