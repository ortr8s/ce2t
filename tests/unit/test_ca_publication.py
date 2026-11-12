from dataclasses import replace

import pytest
from test_exploit_esc7 import (
    ACTOR_SID,
    BASE_VALUES,
    WITHOUT_OFFICER,
    FakeCATransport,
    _ca_ace,
    _ca_security,
    _context,
    _rollback_context,
)
from test_principal_resolver import PrincipalDirectory

from ce2t.application.exploit.esc7 import ExploitEsc7Service
from ce2t.application.exploit.rollback import RollbackService
from ce2t.codecs.ca_templates import encode_templates, parse_templates, same_templates
from ce2t.exceptions import ConfigurationError, TransportError, WorkspaceError
from ce2t.models.constants import CA_ACCESS_ADMIN
from ce2t.modules.exploit.esc7 import ExploitEsc7Module
from ce2t.transport.interfaces import RawDirectoryEntry
from ce2t.workspace.store import WorkspaceStore

ORIGINAL = encode_templates((("User", "1.2.3"), ("Machine", "1.2.4")))
PUBLISHED = encode_templates((*parse_templates(ORIGINAL), ("SubCA", "1.2.5")))
ADMIN = _ca_security([_ca_ace(ACTOR_SID, CA_ACCESS_ADMIN)])
VALUES = BASE_VALUES | {"OPERATION": "PUBLISH_TEMPLATE", "TEMPLATE": "SubCA"}


class Directory(PrincipalDirectory):
    present = True

    def search(self, base, ldap_filter, attributes, **kwargs):
        if "pKICertificateTemplate" in ldap_filter:
            assert "(cn=SubCA)" in ldap_filter
            return [RawDirectoryEntry(
                "CN=SubCA," + base, {"cn": "SubCA", "msPKI-Cert-Template-OID": "1.2.5"}, {},
            )] if self.present else []
        return super().search(base, ldap_filter, attributes, **kwargs)


class Transport(FakeCATransport):
    def __init__(self, templates=ORIGINAL):
        super().__init__(ADMIN)
        self.templates = templates
        self.template_reads = 0
        self.template_writes = []
        self.events = []
        self.after_write = None
        self.read_error = False

    def read_templates(self, target, credentials):
        self.template_reads += 1
        if self.read_error and self.template_writes:
            raise TransportError("Read unavailable")
        return self.templates

    def write_templates(self, target, credentials, *, expected, templates):
        if not same_templates(expected, self.templates):
            raise TransportError("Concurrent publication; write blocked")
        self.templates = templates
        self.template_writes.append(templates)
        self.events.append("templates")
        if self.after_write:
            raise self.after_write
        return templates

    def write(self, *args, **kwargs):
        result = super().write(*args, **kwargs)
        self.events.append("security")
        return result


@pytest.fixture
def context(tmp_path):
    ctx = replace(_context(tmp_path, VALUES), directory=Directory())
    try:
        yield ctx
    finally:
        ctx.workspace.close()


def test_dry_run_reads_live_template_without_writing_or_journaling(context):
    transport = Transport()
    ctx = replace(context, values={k: v for k, v in VALUES.items() if k != "DRY_RUN"})
    result = ExploitEsc7Service(transport).run(ctx)
    assert result.status == "dry-run"
    assert "PUBLISH_TEMPLATE SubCA" in " ".join(result.messages)
    assert not transport.template_writes
    assert not context.workspace.open_ca_modifications()


@pytest.mark.parametrize("initial", [ORIGINAL, encode_templates(())])
def test_publish_and_rollback_preserve_original_list(context, initial):
    transport = Transport(initial)
    assert ExploitEsc7Service(transport).run(context).status == "ok"
    record, = context.workspace.open_ca_modifications()
    assert record.operation == "PUBLISH_TEMPLATE" and record.state == "applied"
    assert record.original == initial
    assert parse_templates(transport.templates) == (*parse_templates(initial), ("SubCA", "1.2.5"))
    assert not transport.writes  # No SetCASecurity during publication.
    result = RollbackService(transport_factory=lambda: transport).run(
        _rollback_context(context, "false")
    )
    assert result.status == "ok"
    assert transport.templates == initial
    assert not context.workspace.open_ca_modifications()


def test_already_published_is_noop_even_without_manageca(context):
    transport = Transport(encode_templates((("subca", "1.2.5"),)))
    transport.security = WITHOUT_OFFICER
    assert ExploitEsc7Service(transport).run(context).status == "ok"
    assert not transport.template_writes
    assert not context.workspace.open_ca_modifications()


def test_missing_template_is_refused_before_journal(context):
    context.directory.present = False
    transport = Transport()
    with pytest.raises(ConfigurationError, match="readable object"):
        ExploitEsc7Service(transport).run(context)
    assert not transport.template_writes
    assert not context.workspace.open_ca_modifications()


@pytest.mark.parametrize("dry_run", ["true", "false"])
def test_manageca_is_required(context, dry_run):
    transport = Transport()
    transport.security = WITHOUT_OFFICER
    with pytest.raises(ConfigurationError, match="confirmed ManageCA"):
        ExploitEsc7Service(transport).run(replace(context, values=VALUES | {"DRY_RUN": dry_run}))
    assert not context.workspace.open_ca_modifications()
    assert not transport.template_writes


def test_grant_and_publication_can_coexist_and_restore_in_reverse_order(context):
    transport = Transport()
    service = ExploitEsc7Service(transport)
    assert service.run(replace(context, values=BASE_VALUES)).status == "ok"
    assert service.run(context).status == "ok"
    assert len(context.workspace.open_ca_modifications()) == 2
    with pytest.raises(ConfigurationError, match="unrestored publication"):
        service.run(context)
    result = RollbackService(transport_factory=lambda: transport).run(
        _rollback_context(context, "false")
    )
    assert result.status == "ok"
    assert transport.events == ["security", "templates", "templates", "security"]
    assert transport.security == ADMIN and transport.templates == ORIGINAL


def test_dry_rollback_lists_publication_without_remote_reads(context):
    transport = Transport()
    ExploitEsc7Service(transport).run(context)
    reads = transport.template_reads
    result = RollbackService(transport_factory=lambda: transport).run(
        _rollback_context(context, "true")
    )
    assert result.status == "dry-run"
    assert "restore original published templates: User, Machine" in " ".join(result.messages)
    assert transport.template_reads == reads
    assert len(transport.template_writes) == 1


def test_rollback_blocks_admin_changes(context):
    transport = Transport()
    ExploitEsc7Service(transport).run(context)
    changed = encode_templates((*parse_templates(transport.templates), ("Other", "1.2.6")))
    transport.templates = changed
    result = RollbackService(transport_factory=lambda: transport).run(
        _rollback_context(context, "false")
    )
    assert result.status == "error"
    assert "rollback blocked" in " ".join(result.messages)
    assert len(transport.template_writes) == 1
    assert transport.templates == changed
    assert context.workspace.open_ca_modifications()[0].state == "restore_failed"


def test_reordering_and_name_case_do_not_block_rollback(context):
    transport = Transport()
    ExploitEsc7Service(transport).run(context)
    transport.templates = encode_templates(tuple(
        (name.lower(), oid) for name, oid in reversed(parse_templates(transport.templates))
    ))
    assert RollbackService(transport_factory=lambda: transport).run(
        _rollback_context(context, "false")
    ).status == "ok"


def test_lost_publication_reply_is_reconciled_without_retry(context):
    transport = Transport()
    transport.after_write = TransportError("Lost reply")
    result = ExploitEsc7Service(transport).run(context)
    assert result.status == "ok"
    assert "fresh read" in " ".join(result.messages)
    assert len(transport.template_writes) == 1
    assert context.workspace.open_ca_modifications()[0].state == "applied"


def test_unreadable_after_write_keeps_open_record_and_reports_it(context):
    transport = Transport()
    transport.after_write = TransportError("Lost reply")
    transport.read_error = True
    with pytest.raises(TransportError, match="CA#1.*show rollbacks.*exploit/rollback"):
        ExploitEsc7Service(transport).run(context)
    assert context.workspace.open_ca_modifications()[0].state == "planned"
    assert len(transport.template_writes) == 1


def test_interruption_during_publication_reports_record(context):
    transport = Transport()
    transport.after_write = KeyboardInterrupt()
    messages = []
    with pytest.raises(KeyboardInterrupt):
        ExploitEsc7Service(transport).run(replace(context, progress=messages.append))
    assert context.workspace.open_ca_modifications()[0].state == "planned"
    assert any("CA#1" in m and "exploit/rollback" in m for m in messages)


def test_v9_migration_keeps_security_record_and_allows_publication(context):
    transport = Transport()
    ExploitEsc7Service(transport).run(replace(context, values=BASE_VALUES))
    db = context.workspace._connection
    # Recreate the previous schema with a real open security record.
    db.execute("DROP INDEX ca_modifications_open")
    db.execute("ALTER TABLE ca_modifications DROP COLUMN operation")
    db.execute("CREATE UNIQUE INDEX ca_modifications_open ON ca_modifications"
               "(domain, ca_host, ca_name) WHERE state != 'restored'")
    db.execute("DELETE FROM schema_migrations WHERE version = 10")
    db.commit()
    reopened = WorkspaceStore(context.workspace.directory.parent).open("lab")
    try:
        record, = reopened.open_ca_modifications()
        assert record.operation == "GRANT_OFFICER" and record.original == ADMIN
        result = ExploitEsc7Service(transport).run(replace(context, workspace=reopened))
        assert result.status == "ok"
        assert len(reopened.open_ca_modifications()) == 2
    finally:
        reopened.close()


def test_journal_rejects_second_open_publication(context):
    transport = Transport()
    ExploitEsc7Service(transport).run(context)
    record, = context.workspace.open_ca_modifications()
    with pytest.raises(WorkspaceError):
        context.workspace.record_ca_modification(
            module_name=record.module_name, operation=record.operation, ca_id=record.ca_id,
            domain=record.domain.upper(), ca_name=record.ca_name.lower(), ca_host=record.ca_host,
            address=record.address, actor_sid=record.actor_sid,
            original=record.original, applied=record.applied,
        )


def test_module_validates_template_only_for_publication():
    module = ExploitEsc7Module()
    assert module.validate({"CA": "TEST-CA"}) == []
    assert module.validate({"CA": "TEST-CA", "OPERATION": "PUBLISH_TEMPLATE"}) == ["TEMPLATE"]


def test_invalid_operation_is_refused(context):
    with pytest.raises(ConfigurationError, match="OPERATION must be"):
        ExploitEsc7Service(Transport()).run(replace(context, values=VALUES | {"OPERATION": "typo"}))


@pytest.mark.parametrize("data", [b"", b"x", "User\n1.2\n".encode("utf-16-le"),
    "User\n\0".encode("utf-16-le"), "User\n1\nuser\n2\n\0".encode("utf-16-le")])
def test_codec_rejects_malformed_lists(data):
    with pytest.raises(ValueError):
        parse_templates(data)


def test_empty_and_legacy_template_lists_roundtrip():
    for entries in [(), (("Legacy", ""),), (("User", "1.2.3"), ("Legacy", ""))]:
        assert parse_templates(encode_templates(entries)) == entries


def test_codec_rejects_separator_injection():
    with pytest.raises(ValueError):
        encode_templates((("SubCA\n1.2\nInjected", "1.3"),))


def test_oid_change_is_a_conflict():
    assert not same_templates(encode_templates((("User", "1.2"),)),
                              encode_templates((("User", "1.3"),)))
