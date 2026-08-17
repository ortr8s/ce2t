import os
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.exceptions import WorkspaceError
from ce2t.workspace.store import WorkspaceStore


def test_sqlite_round_trip_and_permissions(tmp_path: Path, vulnerable_snapshot) -> None:
    database = WorkspaceStore(tmp_path).open("lab")
    findings = ESC1Check().evaluate(vulnerable_snapshot)
    try:
        database.save_assessment(vulnerable_snapshot, findings, "scan/all")
        loaded = database.active_findings()
        assert loaded == findings
        assert os.stat(database.path).st_mode & 0o777 == 0o600
        assert os.stat(database.directory).st_mode & 0o777 == 0o700
    finally:
        database.close()


def test_complete_rescan_supersedes_old_findings(
    tmp_path: Path, vulnerable_snapshot, secure_snapshot
) -> None:
    database = WorkspaceStore(tmp_path).open("lab")
    try:
        database.save_assessment(
            vulnerable_snapshot, ESC1Check().evaluate(vulnerable_snapshot), "scan/all"
        )
        second = replace(secure_snapshot, scan_id="scan-0002")
        database.save_assessment(second, [], "scan/all")
        assert database.active_findings() == []
    finally:
        database.close()


def test_incomplete_rescan_does_not_erase_last_confirmed_finding(
    tmp_path: Path, vulnerable_snapshot
) -> None:
    database = WorkspaceStore(tmp_path).open("lab")
    try:
        findings = ESC1Check().evaluate(vulnerable_snapshot)
        database.save_assessment(vulnerable_snapshot, findings, "scan/all")
        incomplete = replace(
            vulnerable_snapshot,
            scan_id="scan-0002",
            complete=False,
            collection_errors=("ACL unavailable",),
            certificate_templates=(
                replace(vulnerable_snapshot.certificate_templates[0], security_descriptor=None),
            ),
        )
        database.save_assessment(incomplete, [], "scan/all")
        assert database.active_findings() == findings
    finally:
        database.close()


def test_workspace_database_symlink_is_rejected(tmp_path: Path) -> None:
    workspace = tmp_path / "lab"
    workspace.mkdir()
    target = tmp_path / "target.sqlite3"
    target.touch()
    (workspace / "workspace.sqlite3").symlink_to(target)
    with pytest.raises(WorkspaceError):
        WorkspaceStore(tmp_path).open("lab")


def test_workspace_schema_has_no_integrity_or_foreign_key_errors(
    tmp_path: Path, vulnerable_snapshot
) -> None:
    database = WorkspaceStore(tmp_path).open("lab")
    try:
        database.save_assessment(
            vulnerable_snapshot, ESC1Check().evaluate(vulnerable_snapshot), "scan/all"
        )
        connection = sqlite3.connect(database.path)
        try:
            assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        finally:
            connection.close()
    finally:
        database.close()
