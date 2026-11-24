from __future__ import annotations

import os
import re
import sqlite3
from contextlib import suppress
from pathlib import Path

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.exceptions import WorkspaceError
from ce2t.models import (
    CollectionSnapshot,
    EndpointProtocol,
    Finding,
)
from ce2t.workspace.artifacts import ArtifactRegistry
from ce2t.workspace.findings import FindingRecords
from ce2t.workspace.journal import ModificationJournal
from ce2t.workspace.migrations import (
    SCHEMA_V1,
    SCHEMA_V2,
    SCHEMA_V3,
    SCHEMA_V4,
    SCHEMA_V5,
    SCHEMA_V6,
    SCHEMA_V7,
    SCHEMA_V8,
    SCHEMA_V9,
    SCHEMA_V10,
    SCHEMA_V11,
    SCHEMA_V12,
    SCHEMA_V13,
)
from ce2t.workspace.snapshots import SnapshotRecords

WORKSPACE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _unread_ca_checks(snapshot: CollectionSnapshot) -> set[tuple[str, str]]:
    """Protect prior findings when the fields needed to reassess them are missing."""
    unread: set[tuple[str, str]] = set()
    for ca in snapshot.certificate_authorities:
        policy = ca.service_policy
        observed = {
            "ESC6": (
                policy is not None
                and policy.uses_default_policy_module()
                and policy.edit_flags is not None
            ),
            "ESC11": policy is not None and policy.interface_flags is not None,
            "ESC16": policy is not None and policy.disabled_extensions is not None,
            "ESC7": False,
        }
        if policy is not None and policy.security is not None:
            try:
                parse_policy_acl(policy.security)
                observed["ESC7"] = True
            except (ValueError, UnicodeError):
                pass
        endpoints = [
            endpoint
            for endpoint in snapshot.enrollment_endpoints
            if endpoint.ca_id == ca.stable_id
            and endpoint.protocol in (EndpointProtocol.HTTP, EndpointProtocol.HTTPS)
        ]
        observed["ESC8"] = bool(endpoints) and all(
            endpoint.reachable is False
            or endpoint.ntlm_enabled is False
            or (
                endpoint.reachable is True
                and endpoint.ntlm_enabled is True
                and (
                    endpoint.protocol is EndpointProtocol.HTTP
                    or endpoint.extended_protection is not None
                )
            )
            for endpoint in endpoints
        )
        unread.update(
            (ca.distinguished_name.casefold(), esc_id)
            for esc_id, complete in observed.items()
            if not complete
        )
    return unread


class WorkspaceDatabase(
    SnapshotRecords, FindingRecords, ModificationJournal, ArtifactRegistry
):
    def __init__(self, root: Path, name: str) -> None:
        if not WORKSPACE_NAME.fullmatch(name):
            raise WorkspaceError(
                "Workspace name must contain only letters, digits, dot, underscore, or hyphen"
            )
        self.name = name
        self.directory = root / name
        self.path = self.directory / "workspace.sqlite3"
        try:
            if root.is_symlink():
                raise WorkspaceError("Workspace root cannot be a symbolic link")
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(root, 0o700)
            if self.directory.is_symlink():
                raise WorkspaceError("Workspace directory cannot be a symbolic link")
            self.directory.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.directory, 0o700)
            if self.path.is_symlink():
                raise WorkspaceError("Workspace database cannot be a symbolic link")
            self._connection = sqlite3.connect(self.path)
            try:
                os.chmod(self.path, 0o600)
                self._connection.execute("PRAGMA foreign_keys = ON")
                self._connection.execute("PRAGMA journal_mode = DELETE")
                self._connection.execute("PRAGMA synchronous = FULL")
                self._connection.execute("PRAGMA busy_timeout = 5000")
                self._migrate()
            except BaseException:
                with suppress(sqlite3.Error):
                    self._connection.close()
                raise
        except (OSError, sqlite3.Error) as exc:
            raise WorkspaceError(f"Could not open workspace '{name}': {exc}") from exc

    def _migrate(self) -> None:
        try:
            with self._connection:
                self._connection.executescript(SCHEMA_V1)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (1)"
                )
                self._connection.executescript(SCHEMA_V2)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (2)"
                )
                self._connection.executescript(SCHEMA_V3)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (3)"
                )
                self._connection.executescript(SCHEMA_V4)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (4)"
                )
                self._connection.executescript(SCHEMA_V5)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (5)"
                )
                self._connection.executescript(SCHEMA_V6)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (6)"
                )
                self._connection.executescript(SCHEMA_V7)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (7)"
                )
                # ALTER TABLE is not idempotent, so this one runs once per workspace.
                if self._connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = 8"
                ).fetchone() is None:
                    self._connection.executescript(SCHEMA_V8)
                    self._connection.execute(
                        "INSERT INTO schema_migrations(version) VALUES (8)"
                    )
                self._connection.executescript(SCHEMA_V9)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (9)"
                )
                if self._connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = 10"
                ).fetchone() is None:
                    self._connection.executescript(SCHEMA_V10)
                if self._connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = 11"
                ).fetchone() is None:
                    self._connection.executescript(SCHEMA_V11)
                self._connection.executescript(SCHEMA_V12)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (12)"
                )
                self._connection.executescript(SCHEMA_V13)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (13)"
                )
                self._connection.execute(
                    "INSERT OR IGNORE INTO workspace(singleton, name) VALUES (1, ?)",
                    (self.name,),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("SQLite workspace migration failed") from exc

    def save_assessment(
        self, snapshot: CollectionSnapshot, findings: list[Finding], module_name: str
    ) -> None:
        try:
            with self._connection:
                if snapshot.complete:
                    unread = _unread_ca_checks(snapshot)
                    active = self._connection.execute(
                        "SELECT id, affected_reference, esc_id FROM findings "
                        "WHERE lifecycle = 'active'"
                    ).fetchall()
                    self._connection.executemany(
                        """
                        UPDATE findings SET lifecycle = 'superseded'
                        WHERE id = ? AND lifecycle = 'active'
                        """,
                        (
                            (finding_id,)
                            for finding_id, reference, esc_id in active
                            if (reference.casefold(), esc_id) not in unread
                        ),
                    )
                self._insert_scan(snapshot)
                self._insert_domain(snapshot)
                self._insert_principals(snapshot)
                self._insert_authorities(snapshot)
                self._insert_templates(snapshot)
                self._insert_publications(snapshot)
                self._insert_endpoints(snapshot)
                self._insert_pki_objects(snapshot)
                for finding in findings:
                    self._connection.execute(
                        """
                        UPDATE findings SET lifecycle = 'superseded'
                        WHERE lifecycle = 'active' AND fingerprint = ?
                        """,
                        (finding.fingerprint,),
                    )
                    self._insert_finding(finding)
                self._connection.execute(
                    """
                    INSERT INTO module_runs(scan_id, module_name, status, redacted_options_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (snapshot.scan_id, module_name, "ok", "{}"),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not atomically persist assessment") from exc

    def close(self) -> None:
        self._connection.close()


class WorkspaceStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def open(self, name: str) -> WorkspaceDatabase:
        return WorkspaceDatabase(self.root, name)

    def list_workspaces(self) -> tuple[str, ...]:
        if not self.root.exists():
            return ()
        return tuple(
            sorted(
                path.name
                for path in self.root.iterdir()
                if path.is_dir() and not path.is_symlink() and WORKSPACE_NAME.fullmatch(path.name)
            )
        )
