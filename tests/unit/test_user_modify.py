from __future__ import annotations

from dataclasses import replace

import pytest
from ldap3 import BASE, MOCK_SYNC, SUBTREE, Connection, Server

from ce2t.application.contract import ModuleRunContext
from ce2t.application.exploit.rollback import RollbackService
from ce2t.application.user.modify import UPN_ATTRIBUTE, UserModifyService
from ce2t.exceptions import ConfigurationError, TransportError, WorkspaceError
from ce2t.modules.user.modify import UserModifyModule
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.interfaces import RawDirectoryEntry
from ce2t.transport.ldap_write import Ldap3DirectoryWriter
from ce2t.workspace.store import WorkspaceStore

BASE_DN = "DC=example,DC=test"
USER_DN = f"CN=Alice,OU=Users,{BASE_DN}"
OLD_UPN = "alice@example.test"
NEW_UPN = "alice.renamed@example.test"


class MockDirectory:
    connected = True
    security_summary = "mock"

    def __init__(self, connection):
        self.connection = connection
        self.searches = []

    def search(self, base, ldap_filter, attributes, *, scope="SUBTREE", **kwargs):
        self.searches.append((base, ldap_filter))
        if base == "":
            return [RawDirectoryEntry("", {"defaultNamingContext": BASE_DN}, {})]
        self.connection.bind()
        self.connection.search(
            base, ldap_filter, BASE if scope == "BASE" else SUBTREE, attributes=list(attributes),
        )
        return [
            RawDirectoryEntry(item["dn"], item["attributes"], item["raw_attributes"])
            for item in self.connection.response if item["type"] == "searchResEntry"
        ]


@pytest.fixture
def operation(tmp_path):
    connection = Connection(Server("mock"), client_strategy=MOCK_SYNC, raise_exceptions=True)
    connection.bind()
    connection.strategy.add_entry(
        USER_DN,
        {"objectClass": ["top", "person", "user"], "objectCategory": "person",
         "distinguishedName": USER_DN, "sAMAccountName": "alice", UPN_ATTRIBUTE: OLD_UPN,
         "description": "preserve this attribute"},
    )
    directory = MockDirectory(connection)
    workspace = WorkspaceStore(tmp_path).open("users")

    class MockWriter(Ldap3DirectoryWriter):
        opened = 0
        writes = []

        def open(self):
            MockWriter.opened += 1
            connection.bind()
            self._connection = connection

        def replace(self, dn, changes):
            MockWriter.writes.append((dn, dict(changes)))
            super().replace(dn, changes)

    context = ModuleRunContext(
        directory=directory, domain="example.test", username="operator", workspace=workspace,
        connection=ConnectionSettings("192.0.2.10", "dc.example.test", "example.test"),
        credentials=CredentialMaterial("operator", "temporary-secret"),
        values={"USER": "alice", "UPN": NEW_UPN, "DRY_RUN": "false"},
    )
    yield context, MockWriter, directory
    workspace.close()
    connection.unbind()


def read_user(directory):
    return directory.search(
        USER_DN, "(objectClass=*)", [UPN_ATTRIBUTE, "description"], scope="BASE",
    )[0].raw_attributes


@pytest.mark.parametrize("selector", ["alice", OLD_UPN, USER_DN])
def test_modify_resolves_one_user_and_writes_only_upn(operation, selector):
    context, writer, directory = operation
    result = UserModifyModule(UserModifyService(writer)).run(
        replace(context, values={**context.values, "USER": selector}),
    )
    assert result.status == "ok"
    assert "verified" in " ".join(result.messages)
    assert writer.writes == [(USER_DN, {UPN_ATTRIBUTE: (NEW_UPN,)})]
    assert not directory.connection.bound
    actual = read_user(directory)
    assert actual[UPN_ATTRIBUTE] == [NEW_UPN.encode()]
    assert actual["description"] == [b"preserve this attribute"]
    [record] = context.workspace.open_modifications()
    assert record.module_name == "user/modify"
    assert record.original == {UPN_ATTRIBUTE: (OLD_UPN,)}
    assert record.applied == {UPN_ATTRIBUTE: (NEW_UPN,)}
    assert record.state == "applied"


@pytest.mark.parametrize("dry_run", [None, "true"])
def test_dry_run_reads_live_user_without_a_scan_or_write(operation, dry_run):
    context, writer, directory = operation
    values = {"USER": "alice", "UPN": NEW_UPN}
    if dry_run is not None:
        values["DRY_RUN"] = dry_run
    result = UserModifyService(writer).run(replace(context, values=values))
    assert result.status == "dry-run"
    assert OLD_UPN in " ".join(result.messages)
    assert NEW_UPN in " ".join(result.messages)
    assert writer.opened == 0
    assert context.workspace.latest_snapshot() is None
    assert context.workspace.open_modifications() == ()
    assert read_user(directory)[UPN_ATTRIBUTE] == [OLD_UPN.encode()]


@pytest.mark.parametrize("absent", [False, True])
def test_rollback_restores_original_upn_including_absence(operation, absent):
    context, writer, directory = operation
    if absent:
        del directory.connection.strategy.entries[USER_DN][UPN_ATTRIBUTE]
    UserModifyService(writer).run(context)
    [record] = context.workspace.open_modifications()
    assert record.original[UPN_ATTRIBUTE] == (None if absent else (OLD_UPN,))
    result = RollbackService(writer_factory=writer).run(context)
    assert result.status == "ok"
    assert context.workspace.open_modifications() == ()
    assert read_user(directory).get(UPN_ATTRIBUTE, []) == ([] if absent else [OLD_UPN.encode()])


def test_an_unchanged_upn_creates_no_write_or_recovery_record(operation):
    context, writer, _ = operation
    result = UserModifyService(writer).run(
        replace(context, values={**context.values, "UPN": OLD_UPN}),
    )
    assert result.status == "ok"
    assert writer.writes == []
    assert context.workspace.open_modifications() == ()


@pytest.mark.parametrize("field", ["credentials", "connection", "directory"])
def test_modify_requires_the_authenticated_session(operation, field):
    context, writer, _ = operation
    with pytest.raises(ConfigurationError, match="session"):
        UserModifyService(writer).run(replace(context, **{field: None}))
    assert writer.opened == 0


@pytest.mark.parametrize(
    ("name", "value"),
    [("USER", ""), ("USER", " \t"), ("UPN", ""), ("UPN", "   "),
     ("UPN", "alice\x00@example.test"), ("UPN", "alice@example.test\n"),
     ("DRY_RUN", "maybe")],
)
def test_invalid_options_fail_before_directory_access(operation, name, value):
    context, writer, directory = operation
    with pytest.raises(ConfigurationError, match=name):
        UserModifyService(writer).run(replace(context, values={**context.values, name: value}))
    assert directory.searches == []
    assert writer.opened == 0


@pytest.mark.parametrize("selector", ["missing", "*", "alice)(objectClass=*)"])
def test_missing_users_and_filter_metacharacters_cannot_select_another_user(operation, selector):
    context, writer, _ = operation
    with pytest.raises(ConfigurationError, match="No user matches"):
        UserModifyService(writer).run(replace(context, values={**context.values, "USER": selector}))
    assert writer.opened == 0


def test_computer_accounts_are_excluded(operation):
    context, writer, directory = operation
    dn = f"CN=PC,{BASE_DN}"
    directory.connection.strategy.add_entry(
        dn, {"objectClass": ["user", "computer"], "objectCategory": "computer",
             "sAMAccountName": "PC$", "distinguishedName": dn},
    )
    with pytest.raises(ConfigurationError, match="No user matches"):
        UserModifyService(writer).run(replace(context, values={**context.values, "USER": "PC$"}))
    assert writer.opened == 0


def test_ambiguous_selector_is_refused(operation):
    context, writer, directory = operation
    dn = f"CN=Other,{BASE_DN}"
    directory.connection.strategy.add_entry(
        dn, {"objectClass": ["person", "user"], "objectCategory": "person",
             "sAMAccountName": "other", UPN_ATTRIBUTE: "alice", "distinguishedName": dn},
    )
    with pytest.raises(ConfigurationError, match="multiple users"):
        UserModifyService(writer).run(context)
    assert writer.opened == 0


def test_unrestored_change_must_be_resolved_before_another_write(operation):
    context, writer, _ = operation
    service = UserModifyService(writer)
    service.run(context)
    with pytest.raises(ConfigurationError, match="exploit/rollback"):
        service.run(replace(context, values={**context.values, "UPN": "another@example.test"}))
    assert len(writer.writes) == 1


@pytest.mark.parametrize("failure", ["denied", "lost_ack", "not_applied", "read_failed"])
def test_failed_or_unconfirmed_write_keeps_recovery_record(operation, monkeypatch, failure):
    context, writer, directory = operation
    original_replace = writer.replace
    original_read = writer.read

    def fail_replace(self, dn, changes):
        [record] = context.workspace.open_modifications()
        assert record.state == "planned"
        assert record.original == {UPN_ATTRIBUTE: (OLD_UPN,)}
        if failure in {"lost_ack", "read_failed"}:
            original_replace(self, dn, changes)
        if failure in {"denied", "lost_ack"}:
            raise TransportError("simulated write failure")

    def fail_read(self, dn, attributes):
        if failure == "read_failed" and writer.writes:
            raise TransportError("simulated read failure")
        return original_read(self, dn, attributes)

    monkeypatch.setattr(writer, "replace", fail_replace)
    monkeypatch.setattr(writer, "read", fail_read)
    with pytest.raises(TransportError, match="Recovery record #1"):
        UserModifyService(writer).run(context)
    assert not directory.connection.bound
    [record] = context.workspace.open_modifications()
    assert record.state == "planned"
    assert record.detail


def test_journal_failure_prevents_the_write(operation, monkeypatch):
    context, writer, directory = operation

    def fail_record(*args, **kwargs):
        raise WorkspaceError("simulated journal failure")

    monkeypatch.setattr(context.workspace, "record_modification", fail_record)
    with pytest.raises(WorkspaceError, match="journal failure"):
        UserModifyService(writer).run(context)
    assert writer.writes == []
    assert read_user(directory)[UPN_ATTRIBUTE] == [OLD_UPN.encode()]
