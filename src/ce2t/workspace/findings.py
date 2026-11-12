from __future__ import annotations

import json
import sqlite3

from ce2t.models import (
    Evidence,
    ExploitabilityStatus,
    ExploitPath,
    Finding,
    ObjectReference,
    ReferenceRole,
)


class FindingRecords:
    """Finding persistence; mixed into WorkspaceDatabase."""

    _connection: sqlite3.Connection

    def _insert_finding(self, finding: Finding) -> None:
        self._connection.execute(
            """
            INSERT INTO findings(
                id, fingerprint, scan_id, lifecycle, esc_id, title, severity, confidence,
                exploitability, exploitability_reason, affected_object, affected_reference,
                description, remediation, prerequisites_json, exploit_module
            ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        for path_ordinal, path in enumerate(finding.related):
            for ordinal, reference in enumerate(path.references):
                self._connection.execute(
                    """
                    INSERT INTO finding_references(
                        finding_id, path_ordinal, ordinal, role, stable_id, name,
                        distinguished_name
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.id,
                        path_ordinal,
                        ordinal,
                        reference.role.value,
                        reference.stable_id,
                        reference.name,
                        reference.distinguished_name,
                    ),
                )
        for ordinal, evidence in enumerate(finding.evidence):
            self._connection.execute(
                """
                INSERT INTO finding_evidence(
                    finding_id, ordinal, source_dn, attribute_name, observed_value,
                    expected_secure_value, explanation
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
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
                    related=self._load_related(row[0]),
                )
            )
        return findings

    def _load_related(self, finding_id: str) -> tuple[ExploitPath, ...]:
        rows = self._connection.execute(
            """
            SELECT path_ordinal, role, stable_id, name, distinguished_name
            FROM finding_references WHERE finding_id = ? ORDER BY path_ordinal, ordinal
            """,
            (finding_id,),
        ).fetchall()
        paths: dict[int, list[ObjectReference]] = {}
        for path_ordinal, role, stable_id, name, distinguished_name in rows:
            paths.setdefault(int(path_ordinal), []).append(
                ObjectReference(
                    role=ReferenceRole(role),
                    stable_id=stable_id,
                    name=name,
                    distinguished_name=distinguished_name,
                )
            )
        return tuple(
            ExploitPath(references=tuple(paths[key])) for key in sorted(paths)
        )

    def finding_fingerprint(self, finding_id: str) -> str | None:
        """Fingerprint of a finding in any lifecycle, including superseded ones."""
        row = self._connection.execute(
            "SELECT fingerprint FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        return str(row[0]) if row is not None else None
