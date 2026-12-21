import json
import os
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest
from test_ca_policy import descriptor

from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.exceptions import WorkspaceError
from ce2t.models import (
    AccessControlEntry,
    EndpointAuthType,
    EndpointProtocol,
    EnrollmentEndpoint,
    PKIObject,
    SecurityDescriptor,
)
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    MICROSOFT_DEFAULT_POLICY_MODULE,
    WRITE_DACL,
)
from ce2t.workspace.migrations import SCHEMA_V6
from ce2t.workspace.store import SCHEMA_V1, WorkspaceStore


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits do not describe Windows ACLs")
def test_workspace_posix_permissions(tmp_path: Path) -> None:
    with closing(WorkspaceStore(tmp_path).open("lab")) as database:
        assert os.stat(database.path).st_mode & 0o777 == 0o600
        assert os.stat(database.directory).st_mode & 0o777 == 0o700


def test_corrupt_database_is_not_replaced(tmp_path: Path) -> None:
    path = tmp_path / "lab" / "workspace.sqlite3"
    path.parent.mkdir()
    original = b"invalid SQLite header" * 20
    path.write_bytes(original)

    with pytest.raises(WorkspaceError, match="Could not open workspace"):
        WorkspaceStore(tmp_path).open("lab")
    assert path.read_bytes() == original


def test_failed_migration_preserves_data_and_can_be_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "lab" / "workspace.sqlite3"
    path.parent.mkdir()
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(SCHEMA_V1)
        connection.execute("INSERT INTO schema_migrations(version) VALUES (1)")
        connection.execute("INSERT INTO workspace(singleton, name) VALUES (1, 'original')")
        connection.commit()

    store = WorkspaceStore(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr("ce2t.workspace.store.SCHEMA_V13", "SELECT * FROM missing_test_table")
        with pytest.raises(WorkspaceError, match="migration failed") as error:
            store.open("lab")
        assert "missing_test_table" in str(error.value.__cause__)

    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT max(version) FROM schema_migrations").fetchone() == (12,)
        assert connection.execute("SELECT name FROM workspace").fetchall() == [("original",)]

    with closing(store.open("lab")), closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT name FROM workspace").fetchall() == [("original",)]
        assert connection.execute("SELECT 1 FROM schema_migrations WHERE version=13").fetchone()
        assert connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)]


def test_second_reader_only_sees_committed_changes(tmp_path: Path) -> None:
    store = WorkspaceStore(tmp_path)
    with closing(store.open("lab")) as writer, closing(store.open("lab")) as reader:
        writer._connection.execute("UPDATE workspace SET name = 'changed' WHERE singleton = 1")
        query = "SELECT name FROM workspace"
        assert reader._connection.execute(query).fetchone() == ("lab",)
        writer._connection.commit()
        assert reader._connection.execute(query).fetchone() == ("changed",)


def test_sqlite_round_trip(tmp_path: Path, vulnerable_snapshot) -> None:
    database = WorkspaceStore(tmp_path).open("lab")
    findings = ESC1Check().evaluate(vulnerable_snapshot)
    try:
        database.save_assessment(vulnerable_snapshot, findings, "scan/all")
        loaded = database.active_findings()
        assert loaded == findings
        assert database.latest_snapshot() == vulnerable_snapshot
        assert not Path(f"{database.path}-wal").exists()
        assert not Path(f"{database.path}-shm").exists()
    finally:
        database.close()


def test_existing_wal_workspace_preserves_data_without_sidecars(
    tmp_path: Path, vulnerable_snapshot
) -> None:
    store = WorkspaceStore(tmp_path)
    database = store.open("lab")
    findings = ESC1Check().evaluate(vulnerable_snapshot)
    try:
        database.save_assessment(vulnerable_snapshot, findings, "scan/all")
    finally:
        database.close()

    connection = sqlite3.connect(database.path)
    try:
        assert connection.execute("PRAGMA journal_mode = WAL").fetchone() == ("wal",)
    finally:
        connection.close()

    database = store.open("lab")
    try:
        assert database.latest_snapshot() == vulnerable_snapshot
        assert database.active_findings() == findings
        assert not Path(f"{database.path}-wal").exists()
        assert not Path(f"{database.path}-shm").exists()
    finally:
        database.close()


def test_stage3_models_round_trip_through_workspace_v2(tmp_path: Path, vulnerable_snapshot) -> None:
    authority = replace(
        vulnerable_snapshot.certificate_authorities[0],
        ca_certificate_dn="CN=TEST-CA,DC=example,DC=test",
        enrollment_server_values=("120https://ca01.example.test/CES_Kerberos/service.svc/CES",),
        security_descriptor=vulnerable_snapshot.certificate_templates[0].security_descriptor,
    )
    template = replace(
        vulnerable_snapshot.certificate_templates[0],
        private_key_flags=0x10,
        minimum_key_size=2048,
        template_oid="1.3.6.1.4.1.311.21.8.1",
        ra_application_policy_oids=("1.2.3",),
        issuance_policy_oids=("1.2.4",),
        superseded_template_names=("Legacy",),
    )
    endpoint = EnrollmentEndpoint(
        stable_id="endpoint-id",
        ca_id=authority.stable_id,
        protocol=EndpointProtocol.HTTPS,
        url="https://ca01.example.test/CES_Kerberos/service.svc/CES",
        source="msPKI-Enrollment-Servers",
        priority=1,
        authentication=EndpointAuthType.KERBEROS,
        reachable=None,
        ntlm_enabled=None,
        extended_protection=None,
    )
    domain = replace(
        vulnerable_snapshot.domain,
        forest_name="example.test",
        root_domain_naming_context="DC=example,DC=test",
        adcs_present=True,
    )
    snapshot = replace(
        vulnerable_snapshot,
        domain=domain,
        certificate_authorities=(authority,),
        certificate_templates=(template,),
        enrollment_endpoints=(endpoint,),
    )
    database = WorkspaceStore(tmp_path).open("lab")
    try:
        database.save_assessment(snapshot, [], "scan/all")
        assert database.latest_snapshot() == snapshot
    finally:
        database.close()


def test_v11_merges_the_reference_paths_of_stored_findings(
    tmp_path: Path, vulnerable_snapshot
) -> None:
    finding = ESC1Check().evaluate(vulnerable_snapshot)[0]
    store = WorkspaceStore(tmp_path)
    database = store.open("lab")
    database.save_assessment(vulnerable_snapshot, [finding], "scan/all")
    path = database.path
    database.close()
    # Put the workspace back to the v10 shape: one (template, CA) path per publishing CA.
    connection = sqlite3.connect(path)
    try:
        connection.execute("DROP TABLE finding_references")
        connection.executescript(SCHEMA_V6)
        connection.executemany(
            "INSERT INTO finding_references VALUES (?, ?, ?, ?, ?, ?, '')",
            [
                (finding.id, 0, 0, "template", "template-guid", "ESC1"),
                (finding.id, 0, 1, "issuing_ca", "ca-guid", "TEST-CA"),
                (finding.id, 1, 0, "template", "template-guid", "ESC1"),
                (finding.id, 1, 1, "issuing_ca", "ca-2", "SECOND-CA"),
            ],
        )
        connection.execute("DELETE FROM schema_migrations WHERE version = 11")
        connection.commit()
    finally:
        connection.close()

    database = store.open("lab")
    try:
        related = database.active_findings()[0].related
        assert [(item.role.value, item.name) for item in related] == [
            ("template", "ESC1"),
            ("issuing_ca", "TEST-CA"),
            ("issuing_ca", "SECOND-CA"),
        ]
    finally:
        database.close()
    # Reopening must not run the one-time migration again.
    store.open("lab").close()


def test_existing_v1_workspace_is_migrated_additively(tmp_path: Path) -> None:
    workspace = tmp_path / "lab"
    workspace.mkdir()
    path = workspace / "workspace.sqlite3"
    connection = sqlite3.connect(path)
    try:
        connection.executescript(SCHEMA_V1)
        connection.execute("INSERT INTO schema_migrations(version) VALUES (1)")
        connection.execute("INSERT INTO workspace(singleton, name) VALUES (1, 'lab')")
        connection.execute(
            """
            INSERT INTO scan_runs VALUES (
                'legacy-scan', '2026-08-17T00:00:00+00:00', 'example.test',
                'DC01.example.test', 'S-1-5-21-1-2-3-1105',
                'operator@example.test', 1, '[]'
            )
            """
        )
        connection.execute(
            """
            INSERT INTO principals VALUES (
                'legacy-scan', 'S-1-5-21-1-2-3-1105', 'operator@example.test',
                'CN=Operator,DC=example,DC=test', 'user',
                '["S-1-5-21-1-2-3-1105"]', 0
            )
            """
        )
        connection.commit()
    finally:
        connection.close()

    database = WorkspaceStore(tmp_path).open("lab")
    try:
        migrated = sqlite3.connect(database.path)
        try:
            versions = migrated.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
            endpoint_table = migrated.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name = 'enrollment_endpoints'"
            ).fetchone()
            modification_table = migrated.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name = 'directory_modifications'"
            ).fetchone()
            verification_table = migrated.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name = 'esc3_verification'"
            ).fetchone()
            assert versions == [(n,) for n in range(1, 14)]
            # v13 drops the table that held the operator-supplied ESC3 subject.
            assert verification_table is None
            assert endpoint_table == ("enrollment_endpoints",)
            assert modification_table == ("directory_modifications",)
            columns = migrated.execute(
                "SELECT name FROM pragma_table_info('directory_modifications')"
            ).fetchall()
            assert ("operation",) in columns
            assert migrated.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        finally:
            migrated.close()
        snapshot = database.latest_snapshot()
        assert snapshot is not None
        assert snapshot.scan_id == "legacy-scan"
        assert snapshot.domain.dns_name == "example.test"
        assert snapshot.current_principal.name == "operator@example.test"
        assert snapshot.enrollment_endpoints == ()
        assert snapshot.pki_objects == ()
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


@pytest.mark.parametrize(
    ("rescan_policy", "still_active"),
    [
        (CAServicePolicy(errors=("CA policy connection unavailable (gaierror)",)), True),
        (CAServicePolicy(policy_module=MICROSOFT_DEFAULT_POLICY_MODULE,
                         field_sources=(("policy_module", "RRP"),)), True),
        (CAServicePolicy(edit_flags=0, policy_module=MICROSOFT_DEFAULT_POLICY_MODULE,
                         field_sources=(("edit_flags", "MS-CSRA"),)), False),
    ],
)
def test_rescan_keeps_findings_of_a_ca_whose_policy_could_not_be_read(
    tmp_path: Path, vulnerable_snapshot, rescan_policy, still_active
) -> None:
    ca = replace(
        vulnerable_snapshot.certificate_authorities[0],
        service_policy=CAServicePolicy(edit_flags=0x40000, field_sources=(("edit_flags", "RRP"),)),
    )
    first = replace(vulnerable_snapshot, certificate_authorities=(ca,))
    template_finding = ESC1Check().evaluate(first)[0]
    ca_finding = replace(
        template_finding,
        id="scan-0001-ca",
        fingerprint="ca-fingerprint",
        esc_id="ESC6",
        affected_reference=ca.distinguished_name,
    )
    database = WorkspaceStore(tmp_path).open("lab")
    try:
        database.save_assessment(first, [template_finding, ca_finding], "scan/all")
        rescan = replace(
            first,
            scan_id="scan-0002",
            certificate_authorities=(replace(ca, service_policy=rescan_policy),),
        )
        database.save_assessment(rescan, [], "scan/all")
        assert database.active_findings() == ([ca_finding] if still_active else [])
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


@pytest.mark.parametrize(
    ("esc_id", "policy", "still_active"),
    [
        ("ESC6", CAServicePolicy(interface_flags=0), True),
        ("ESC7", CAServicePolicy(edit_flags=0), True),
        ("ESC7", CAServicePolicy(security=b"invalid"), True),
        ("ESC7", CAServicePolicy(security=descriptor()), False),
        ("ESC11", CAServicePolicy(edit_flags=0), True),
        ("ESC11", CAServicePolicy(interface_flags=0x200), False),
        ("ESC16", CAServicePolicy(edit_flags=0), True),
        ("ESC16", CAServicePolicy(disabled_extensions=()), False),
        ("ESC8", CAServicePolicy(edit_flags=0, interface_flags=0x200), True),
    ],
)
@pytest.mark.parametrize("ca_name", ["TEST-CA", "Żółć"])
def test_ca_findings_require_their_own_evidence_to_be_superseded(
    tmp_path, vulnerable_snapshot, esc_id, policy, still_active, ca_name
):
    ca = vulnerable_snapshot.certificate_authorities[0]
    ca = replace(ca, distinguished_name=ca.distinguished_name.replace("TEST-CA", ca_name))
    vulnerable_snapshot = replace(vulnerable_snapshot, certificate_authorities=(ca,))
    finding = replace(
        ESC1Check().evaluate(vulnerable_snapshot)[0],
        esc_id=esc_id,
        affected_reference=ca.distinguished_name.upper(),
    )
    database = WorkspaceStore(tmp_path).open("lab")
    try:
        database.save_assessment(vulnerable_snapshot, [finding], "scan/all")
        rescan = replace(
            vulnerable_snapshot,
            scan_id="scan-0002",
            certificate_authorities=(replace(ca, service_policy=policy),),
        )
        database.save_assessment(rescan, [], "scan/all")

        assert database.active_findings() == ([finding] if still_active else [])
    finally:
        database.close()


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


def test_esc4_and_acl_flags_survive_sqlite_round_trip(tmp_path, vulnerable_snapshot):
    template = vulnerable_snapshot.certificate_templates[0]
    sd = template.security_descriptor
    sd = replace(
        sd,
        dacl=sd.dacl
        + (
            AccessControlEntry(AUTHENTICATED_USERS_SID, WRITE_DACL, False, inherit_only=True),
            AccessControlEntry(AUTHENTICATED_USERS_SID, WRITE_DACL, True, inherited=True),
        ),
    )
    snapshot = replace(
        vulnerable_snapshot,
        certificate_templates=(
            replace(
                template,
                security_descriptor=sd,
            ),
        ),
    )
    findings = ESCAnalyzer().analyze(snapshot)
    assert any(finding.esc_id == "ESC4" for finding in findings)
    database = WorkspaceStore(tmp_path).open("esc4")
    try:
        database.save_assessment(snapshot, findings, "scan/all")
        loaded = database.latest_snapshot()
        assert loaded == snapshot
        assert database.active_findings() == findings
        assert ESCAnalyzer().analyze(loaded) == findings
    finally:
        database.close()


def test_legacy_acl_flags_are_unknown_and_do_not_erase_stored_findings(
    tmp_path,
    vulnerable_snapshot,
):
    database = WorkspaceStore(tmp_path).open("legacy")
    original = ESCAnalyzer().analyze(vulnerable_snapshot)
    try:
        database.save_assessment(vulnerable_snapshot, original, "scan/all")
        with closing(sqlite3.connect(database.path)) as connection, connection:
            raw = json.loads(
                connection.execute(
                    "SELECT security_descriptor_json FROM certificate_templates"
                ).fetchone()[0]
            )
            raw.pop("access_evidence_complete")
            raw.pop("null_dacl")
            for ace in raw["dacl"]:
                ace.pop("inherit_only")
            connection.execute(
                "UPDATE certificate_templates SET security_descriptor_json=?", (json.dumps(raw),)
            )
        loaded = database.latest_snapshot()
        assert not loaded.complete
        assert "recollect" in loaded.collection_errors[0]
        assert ESCAnalyzer().analyze(loaded) == []
        database.save_assessment(replace(loaded, scan_id="second"), [], "scan/all")
        assert database.active_findings() == original
    finally:
        database.close()


def test_esc5_pki_objects_survive_sqlite_round_trip(tmp_path, vulnerable_snapshot):
    snapshot = replace(
        vulnerable_snapshot,
        pki_objects=(
            PKIObject(
                stable_id="policy-guid",
                name="1.ABCDEF",
                distinguished_name=(
                    "CN=1.ABCDEF,CN=OID,CN=Public Key Services,CN=Services,"
                    "CN=Configuration,DC=example,DC=test"
                ),
                object_class="msPKI-Enterprise-Oid",
                security_descriptor=None,
                oid="1.3.6.1.4.1.311.21.8.1.2",
                group_link_dn="CN=ESC13 Group,CN=Users,DC=example,DC=test",
            ),
            PKIObject(
                stable_id="pks-guid",
                name="Public Key Services",
                distinguished_name=(
                    "CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test"
                ),
                object_class="container",
                security_descriptor=SecurityDescriptor(
                    owner_sid="S-1-5-32-544",
                    dacl=(AccessControlEntry(AUTHENTICATED_USERS_SID, WRITE_DACL, True),),
                ),
            ),
        ),
    )
    findings = ESCAnalyzer().analyze(snapshot)
    assert any(finding.esc_id == "ESC5" for finding in findings)
    database = WorkspaceStore(tmp_path).open("esc5")
    try:
        database.save_assessment(snapshot, findings, "scan/all")
        loaded = database.latest_snapshot()
        assert loaded == snapshot
        assert ESCAnalyzer().analyze(loaded) == findings
    finally:
        database.close()
