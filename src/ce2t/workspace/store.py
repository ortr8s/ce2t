from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path

from ce2t.exceptions import WorkspaceError
from ce2t.models import CollectionSnapshot, Evidence, ExploitabilityStatus, Finding

WORKSPACE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS workspace (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    captured_at TEXT NOT NULL,
    domain_name TEXT NOT NULL,
    source_dc TEXT NOT NULL,
    current_principal_sid TEXT NOT NULL,
    current_principal_name TEXT NOT NULL,
    complete INTEGER NOT NULL,
    collection_errors_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS principals (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    sid TEXT NOT NULL,
    name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    principal_type TEXT NOT NULL,
    token_sids_json TEXT NOT NULL,
    privileged INTEGER NOT NULL,
    PRIMARY KEY (scan_id, sid)
);
CREATE TABLE IF NOT EXISTS certificate_authorities (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    stable_id TEXT NOT NULL,
    name TEXT NOT NULL,
    dns_host_name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    PRIMARY KEY (scan_id, stable_id)
);
CREATE TABLE IF NOT EXISTS certificate_templates (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    stable_id TEXT NOT NULL,
    name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    distinguished_name TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    eku_oids_json TEXT NOT NULL,
    application_policy_oids_json TEXT NOT NULL,
    name_flags INTEGER NOT NULL,
    enrollment_flags INTEGER NOT NULL,
    authorized_signatures_required INTEGER NOT NULL,
    security_descriptor_json TEXT,
    PRIMARY KEY (scan_id, stable_id)
);
CREATE TABLE IF NOT EXISTS template_publications (
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    ca_id TEXT NOT NULL,
    template_id TEXT NOT NULL,
    PRIMARY KEY (scan_id, ca_id, template_id),
    FOREIGN KEY (scan_id, ca_id)
        REFERENCES certificate_authorities(scan_id, stable_id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id, template_id)
        REFERENCES certificate_templates(scan_id, stable_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    scan_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    lifecycle TEXT NOT NULL,
    esc_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    exploitability TEXT NOT NULL,
    exploitability_reason TEXT NOT NULL,
    affected_object TEXT NOT NULL,
    affected_reference TEXT NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    prerequisites_json TEXT NOT NULL,
    exploit_module TEXT,
    UNIQUE (scan_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS findings_fingerprint_idx ON findings(fingerprint);
CREATE TABLE IF NOT EXISTS finding_evidence (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    source_dn TEXT NOT NULL,
    attribute_name TEXT NOT NULL,
    observed_value TEXT NOT NULL,
    expected_secure_value TEXT NOT NULL,
    explanation TEXT NOT NULL,
    PRIMARY KEY (finding_id, ordinal)
);
CREATE TABLE IF NOT EXISTS module_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT REFERENCES scan_runs(id),
    module_name TEXT NOT NULL,
    status TEXT NOT NULL,
    redacted_options_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


class WorkspaceDatabase:
    def __init__(self, root: Path, name: str) -> None:
        if not WORKSPACE_NAME.fullmatch(name):
            raise WorkspaceError(
                "Workspace name must contain only letters, digits, dot, underscore, or hyphen"
            )
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.is_symlink():
            raise WorkspaceError("Workspace root cannot be a symbolic link")
        os.chmod(root, 0o700)
        self.name = name
        self.directory = root / name
        if self.directory.is_symlink():
            raise WorkspaceError("Workspace directory cannot be a symbolic link")
        self.directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "workspace.sqlite3"
        if self.path.is_symlink():
            raise WorkspaceError("Workspace database cannot be a symbolic link")
        self._connection = sqlite3.connect(self.path)
        os.chmod(self.path, 0o600)
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.execute("PRAGMA synchronous = FULL")
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._migrate()

    def _migrate(self) -> None:
        try:
            with self._connection:
                self._connection.executescript(SCHEMA)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (1)"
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
                    self._connection.execute(
                        "UPDATE findings SET lifecycle = 'superseded' WHERE lifecycle = 'active'"
                    )
                self._connection.execute(
                    """
                    INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        snapshot.scan_id,
                        snapshot.captured_at.isoformat(),
                        snapshot.domain.dns_name,
                        snapshot.domain.source_dc,
                        snapshot.current_principal.sid,
                        snapshot.current_principal.name,
                        int(snapshot.complete),
                        json.dumps(snapshot.collection_errors),
                    ),
                )
                principal = snapshot.current_principal
                self._connection.execute(
                    "INSERT INTO principals VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        snapshot.scan_id,
                        principal.sid,
                        principal.name,
                        principal.distinguished_name,
                        principal.principal_type,
                        json.dumps(sorted(principal.token_sids)),
                        int(principal.privileged),
                    ),
                )
                for ca in snapshot.certificate_authorities:
                    self._connection.execute(
                        "INSERT INTO certificate_authorities VALUES (?, ?, ?, ?, ?)",
                        (
                            snapshot.scan_id,
                            ca.stable_id,
                            ca.name,
                            ca.dns_host_name,
                            ca.distinguished_name,
                        ),
                    )
                for template in snapshot.certificate_templates:
                    descriptor_json = None
                    if template.security_descriptor is not None:
                        descriptor_json = json.dumps(
                            {
                                "owner_sid": template.security_descriptor.owner_sid,
                                "dacl": [
                                    {
                                        "principal_sid": ace.principal_sid,
                                        "access_mask": ace.access_mask,
                                        "allow": ace.allow,
                                        "object_type": ace.object_type,
                                        "inherited": ace.inherited,
                                    }
                                    for ace in template.security_descriptor.dacl
                                ],
                            }
                        )
                    self._connection.execute(
                        """
                        INSERT INTO certificate_templates
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            snapshot.scan_id,
                            template.stable_id,
                            template.name,
                            template.display_name,
                            template.distinguished_name,
                            template.schema_version,
                            json.dumps(template.eku_oids),
                            json.dumps(template.application_policy_oids),
                            template.name_flags,
                            template.enrollment_flags,
                            template.authorized_signatures_required,
                            descriptor_json,
                        ),
                    )
                for publication in snapshot.publications:
                    self._connection.execute(
                        "INSERT INTO template_publications VALUES (?, ?, ?)",
                        (snapshot.scan_id, publication.ca_id, publication.template_id),
                    )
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

    def _insert_finding(self, finding: Finding) -> None:
        self._connection.execute(
            """
            INSERT INTO findings VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding.id,
                finding.fingerprint,
                finding.scan_id,
                finding.esc_id,
                finding.title,
                finding.severity,
                finding.confidence,
                finding.exploitability.value,
                finding.exploitability_reason,
                finding.affected_object,
                finding.affected_reference,
                finding.description,
                finding.remediation,
                json.dumps(finding.prerequisites),
                finding.exploit_module,
            ),
        )
        for ordinal, evidence in enumerate(finding.evidence):
            self._connection.execute(
                "INSERT INTO finding_evidence VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    finding.id,
                    ordinal,
                    evidence.source_dn,
                    evidence.attribute_name,
                    evidence.observed_value,
                    evidence.expected_secure_value,
                    evidence.explanation,
                ),
            )

    def active_findings(self) -> list[Finding]:
        rows = self._connection.execute(
            """
            SELECT id, fingerprint, scan_id, esc_id, title, severity, confidence,
                   exploitability, exploitability_reason, affected_object,
                   affected_reference, description, remediation, prerequisites_json,
                   exploit_module
            FROM findings WHERE lifecycle = 'active'
            ORDER BY esc_id, affected_object
            """
        ).fetchall()
        findings: list[Finding] = []
        for row in rows:
            evidence_rows = self._connection.execute(
                """
                SELECT source_dn, attribute_name, observed_value,
                       expected_secure_value, explanation
                FROM finding_evidence WHERE finding_id = ? ORDER BY ordinal
                """,
                (row[0],),
            ).fetchall()
            findings.append(
                Finding(
                    id=row[0],
                    fingerprint=row[1],
                    scan_id=row[2],
                    esc_id=row[3],
                    title=row[4],
                    severity=row[5],
                    confidence=row[6],
                    exploitability=ExploitabilityStatus(row[7]),
                    exploitability_reason=row[8],
                    affected_object=row[9],
                    affected_reference=row[10],
                    description=row[11],
                    remediation=row[12],
                    evidence=tuple(Evidence(*evidence) for evidence in evidence_rows),
                    prerequisites=tuple(json.loads(row[13])),
                    exploit_module=row[14],
                )
            )
        return findings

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
                if path.is_dir()
                and not path.is_symlink()
                and WORKSPACE_NAME.fullmatch(path.name)
            )
        )
