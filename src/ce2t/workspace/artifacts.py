from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from ce2t.exceptions import WorkspaceError


@dataclass(frozen=True, slots=True)
class StoredArtifact:
    """Where one credential file lies and whose it is. The secret itself stays in the file."""

    id: int
    kind: str
    path: str
    principal: str
    module_name: str
    detail: str
    created_at: str


class ArtifactRegistry:
    """Index of the credential files modules wrote; mixed into WorkspaceDatabase."""

    _connection: sqlite3.Connection
    _COLUMNS = "id, kind, path, principal, module_name, detail, created_at"

    def add_artifact(
        self, kind: str, path: str, principal: str, module_name: str, detail: str = ""
    ) -> int:
        """Register a file, or refresh the entry of a path written again; return its ID."""
        try:
            with self._connection:
                self._connection.execute(
                    """
                    INSERT INTO artifacts(kind, path, principal, module_name, detail)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(path) DO UPDATE SET
                        kind = excluded.kind, principal = excluded.principal,
                        module_name = excluded.module_name, detail = excluded.detail,
                        created_at = CURRENT_TIMESTAMP
                    """,
                    (kind, path, principal, module_name, detail),
                )
                row = self._connection.execute(
                    "SELECT id FROM artifacts WHERE path = ?", (path,)
                ).fetchone()
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not register the written file in the workspace") from exc
        return int(row[0])

    def artifacts(self) -> list[StoredArtifact]:
        rows = self._connection.execute(
            f"SELECT {self._COLUMNS} FROM artifacts ORDER BY id"  # noqa: S608 - fixed columns
        ).fetchall()
        return [StoredArtifact(*row) for row in rows]

    def artifact(self, artifact_id: int) -> StoredArtifact | None:
        row = self._connection.execute(
            f"SELECT {self._COLUMNS} FROM artifacts WHERE id = ?",  # noqa: S608
            (artifact_id,),
        ).fetchone()
        return StoredArtifact(*row) if row is not None else None

    def artifact_at(self, path: str) -> StoredArtifact | None:
        row = self._connection.execute(
            f"SELECT {self._COLUMNS} FROM artifacts WHERE path = ?",  # noqa: S608
            (path,),
        ).fetchone()
        return StoredArtifact(*row) if row is not None else None

    def remove_artifact(self, artifact_id: int) -> None:
        """Forget the entry. The file, if it still exists, is not touched."""
        try:
            with self._connection:
                self._connection.execute("DELETE FROM artifacts WHERE id = ?", (artifact_id,))
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not remove the entry from the workspace") from exc
