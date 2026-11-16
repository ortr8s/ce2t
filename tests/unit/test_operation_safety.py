from dataclasses import replace

import pytest
import test_exploit_esc4 as esc4
import test_exploit_esc5 as esc5
from test_principal_resolver import DOMAIN_ADMINS_SID, DOMAIN_USERS_SID, USER_DN

from ce2t.application.operation_actor import resolve_operation_actor
from ce2t.exceptions import ConfigurationError, WorkspaceError
from ce2t.models.constants import DS_GENERIC_ALL
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.interfaces import RawDirectoryEntry


@pytest.fixture(params=[esc4, esc5], ids=["esc4", "esc5"])
def operation(request, tmp_path, monkeypatch):
    module = request.param
    monkeypatch.setattr(module.FakeWriter, "last", None)
    if module is esc4:
        monkeypatch.setattr(module.FakeWriter, "fail_after_write", -1)
    else:
        for name in ("fail_add", "fail_exists", "fail_delete", "missing_on_delete"):
            monkeypatch.setattr(module.FakeWriter, name, False)
    context = module._context(tmp_path, dict(module.BASE_VALUES))
    try:
        yield module, context, module._service()
    finally:
        context.workspace.close()


def test_reconnected_account_replaces_the_snapshot_actor(operation):
    module, context, service = operation
    snapshot = context.workspace.latest_snapshot()
    obsolete_sid = "S-1-5-21-111-222-333-9999"
    old_actor = replace(
        snapshot.current_principal,
        sid=obsolete_sid,
        name="previous@example.test",
        token_sids=frozenset({obsolete_sid}),
    )
    context.workspace.save_assessment(
        replace(snapshot, scan_id="previous-account", current_principal=old_actor), [], "scan/all"
    )
    values = dict(context.values) | {"AUTO": "false"}
    # The plan belongs to the dry run; a real run reports only what it did.
    plan = service.run(replace(context, values=values | {"DRY_RUN": "true"}))
    assert any(
        "Actor:" in message and context.credentials.username in message
        for message in plan.messages
    )
    result = service.run(replace(context, values=values))
    assert result.status == "ok"
    assert not any("Actor:" in message for message in result.messages)
    if module is esc5:
        descriptor = esc5.ldaptypes.SR_SECURITY_DESCRIPTOR(
            data=module.FakeWriter.last.added[0][1]["nTSecurityDescriptor"][0]
        )
        assert descriptor["OwnerSid"].formatCanonical() == esc5.USER_SID
        grants = [
            (ace["Ace"]["Sid"].formatCanonical(), ace["Ace"]["Mask"]["Mask"])
            for ace in descriptor["Dacl"].aces
        ]
        assert (esc5.USER_SID, DS_GENERIC_ALL) in grants
        assert all(sid != obsolete_sid for sid, _ in grants)


@pytest.mark.parametrize("dry_run", ["true", "false"])
def test_reconnected_account_cannot_use_the_previous_actors_rights(operation, dry_run):
    module, context, service = operation
    directory = context.directory.principal_directory
    directory.username = "other@example.test"
    directory.sid = "S-1-5-21-111-222-333-9999"
    context = replace(
        context,
        username=directory.username,
        credentials=CredentialMaterial(directory.username, "dummy"),
        values=dict(context.values) | {"DRY_RUN": dry_run},
    )
    with pytest.raises(ConfigurationError, match="no confirmed"):
        service.run(context)
    assert f"userPrincipalName={directory.username}" in directory.login_filters[-1]
    assert module.FakeWriter.last is None
    assert context.workspace.open_modifications() == ()


def test_group_membership_is_refreshed_even_for_the_same_account(operation):
    _, context, _ = operation
    domain = context.workspace.latest_snapshot().domain
    first = resolve_operation_actor(context, domain)
    context.directory.principal_directory.token_group_sid = DOMAIN_ADMINS_SID
    second = resolve_operation_actor(context, domain)
    assert first.sid == second.sid
    assert DOMAIN_USERS_SID in first.token_sids
    assert DOMAIN_USERS_SID not in second.token_sids
    assert DOMAIN_ADMINS_SID in second.token_sids


@pytest.mark.parametrize("raw", [{}, {"tokenGroups": [b"malformed"]}])
def test_incomplete_actor_resolution_stops_before_writing(operation, monkeypatch, raw):
    module, context, service = operation
    directory = context.directory.principal_directory
    search = directory.search

    def incomplete_token(base, *args, **kwargs):
        if base == USER_DN:
            return [RawDirectoryEntry(USER_DN, {}, raw)]
        return search(base, *args, **kwargs)

    monkeypatch.setattr(directory, "search", incomplete_token)
    with pytest.raises(ConfigurationError, match="could not be resolved completely"):
        service.run(context)
    assert module.FakeWriter.last is None
    assert context.workspace.open_modifications() == ()


@pytest.mark.parametrize("failure", [ConfigurationError, KeyboardInterrupt])
@pytest.mark.parametrize("restore_fails", [False, True])
def test_cleanup_result_is_reported_while_preserving_the_original_error(
    operation, monkeypatch, failure, restore_fails
):
    module, context, service = operation
    messages = []
    context = replace(context, progress=messages.append)
    original = failure("request interrupted")

    def fail_request(context):
        raise original

    monkeypatch.setattr(service, "_request", fail_request)
    if module is esc4:
        monkeypatch.setattr(module.FakeWriter, "fail_after_write", 1 if restore_fails else -1)
    else:
        monkeypatch.setattr(module.FakeWriter, "fail_delete", restore_fails)
    with pytest.raises(failure) as caught:
        service.run(context)
    assert caught.value is original
    if restore_fails:
        assert any(
            "[WARNING]" in message and "could not be restored" in message and "#1" in message
            for message in messages
        )
        assert context.workspace.open_modifications()[0].state == "restore_failed"
    else:
        assert any("(record #1)" in message for message in messages)
        assert context.workspace.open_modifications() == ()


def test_cleanup_journal_error_does_not_hide_the_original_failure(operation, monkeypatch):
    _, context, service = operation
    messages = []
    context = replace(context, progress=messages.append)
    original = ConfigurationError("request failed")

    def fail_request(context):
        raise original

    update = context.workspace.update_modification

    def fail_restore_update(identifier, state, detail="", **kwargs):
        if state == "restored":
            raise WorkspaceError("simulated journal failure")
        return update(identifier, state, detail, **kwargs)

    monkeypatch.setattr(service, "_request", fail_request)
    monkeypatch.setattr(context.workspace, "update_modification", fail_restore_update)
    with pytest.raises(ConfigurationError) as caught:
        service.run(context)
    assert caught.value is original
    assert any(
        "could not be confirmed" in message
        and "#1" in message
        and "simulated journal failure" in message
        for message in messages
    )
    assert len(context.workspace.open_modifications()) == 1
