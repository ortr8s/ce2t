from dataclasses import replace

import pytest
import test_exploit_esc4 as esc4
import test_exploit_esc5 as esc5

from ce2t.application.rollback import RollbackService
from ce2t.exceptions import ConfigurationError
from ce2t.models.constants import (
    CLIENT_AUTH_OID,
    ENROLLMENT_FLAG_ATTRIBUTE,
    NO_SECURITY_EXTENSION,
    PEND_ALL_REQUESTS,
    PKI_CERTIFICATE_NAME_FLAG_GUID,
)


@pytest.fixture(params=[esc4, esc5], ids=["esc4", "esc5"])
def operation(request, tmp_path, monkeypatch):
    module = request.param
    monkeypatch.setattr(module.FakeWriter, "last", None)
    if module is esc4:
        monkeypatch.setattr(module.FakeWriter, "present_values", dict(module.PRESENT))
        monkeypatch.setattr(module.FakeWriter, "fail_after_write", -1)
    else:
        for name in ("fail_add", "fail_exists", "fail_delete", "missing_on_delete"):
            monkeypatch.setattr(module.FakeWriter, name, False)
    context = module._context(tmp_path, dict(module.BASE_VALUES))
    enrollment = module.FakeRequestService()
    try:
        yield module, context, module._service(enrollment), enrollment
    finally:
        context.workspace.close()


@pytest.mark.parametrize("option", [None, "false", "true"])
def test_map_bypass_controls_the_template_and_keeps_automatic_cleanup(operation, option):
    module, context, service, enrollment = operation
    values = dict(context.values) | {"SID": "S-1-5-21-111-222-333-500", "SAN": "csr"}
    if option is not None:
        values["MAP_BYPASS"] = option
    result = service.run(replace(context, values=values))
    assert result.status == "ok"
    writer = module.FakeWriter.last
    expected = NO_SECURITY_EXTENSION if option == "true" else 0
    if module is esc4:
        assert int(writer.writes[0].get(ENROLLMENT_FLAG_ATTRIBUTE, ("0",))[0]) == expected
        if option == "true":
            assert writer.writes[1][ENROLLMENT_FLAG_ATTRIBUTE] == ("0",)
    else:
        assert writer.added[0][1][ENROLLMENT_FLAG_ATTRIBUTE] == (str(expected),)
        assert writer.deleted == [module.NEW_DN]
    assert context.workspace.open_modifications() == ()
    assert len(enrollment.calls) == 1
    assert enrollment.calls[0]["SID"] == values["SID"]
    assert enrollment.calls[0]["SAN"] == "csr"
    assert "MAP_BYPASS" not in enrollment.calls[0]


def test_dry_run_describes_map_bypass_without_writing(operation):
    module, context, service, enrollment = operation
    result = service.run(
        replace(context, values=dict(context.values) | {"MAP_BYPASS": "true", "DRY_RUN": "true"})
    )
    assert result.status == "dry-run"
    assert "CT_FLAG_NO_SECURITY_EXTENSION" in "\n".join(result.messages)
    assert "ESC9" in "\n".join(result.messages)
    assert module.FakeWriter.last is None
    assert enrollment.calls == []
    assert context.workspace.open_modifications() == ()


def test_invalid_map_bypass_is_refused_before_any_write(operation):
    module, context, service, enrollment = operation
    with pytest.raises(ConfigurationError, match="MAP_BYPASS must be true or false"):
        service.run(replace(context, values=dict(context.values) | {"MAP_BYPASS": "maybe"}))
    assert module.FakeWriter.last is None
    assert enrollment.calls == []


def test_manual_mode_keeps_a_recoverable_map_bypass_change(operation):
    module, context, service, enrollment = operation
    result = service.run(
        replace(context, values=dict(context.values) | {"MAP_BYPASS": "true", "AUTO": "false"})
    )
    assert result.status == "ok"
    assert enrollment.calls == []
    records = context.workspace.open_modifications()
    assert len(records) == 1
    if module is esc4:
        assert records[0].original[ENROLLMENT_FLAG_ATTRIBUTE] == ("0",)
        assert records[0].applied[ENROLLMENT_FLAG_ATTRIBUTE] == (str(NO_SECURITY_EXTENSION),)
    restored = RollbackService(writer_factory=module.FakeWriter).run(context)
    assert restored.status == "ok"
    assert context.workspace.open_modifications() == ()


@pytest.mark.parametrize(
    "original", [0x20, PEND_ALL_REQUESTS | 0x20, NO_SECURITY_EXTENSION | PEND_ALL_REQUESTS | 0x20]
)
@pytest.mark.parametrize("map_bypass", [False, True])
def test_esc4_merges_enrollment_flags_without_losing_other_bits(original, map_bypass):
    template = replace(esc4._snapshot().certificate_templates[0], enrollment_flags=original)
    changes = [
        change
        for change in esc4._changes(template, map_bypass=map_bypass)
        if change.name == ENROLLMENT_FLAG_ATTRIBUTE
    ]
    expected = original & ~PEND_ALL_REQUESTS
    if map_bypass:
        expected |= NO_SECURITY_EXTENSION
    assert len(changes) == (expected != original)
    if changes:
        assert changes[0].values == (str(expected),)


def test_esc4_restores_exact_original_flags_after_request_failure(tmp_path, monkeypatch):
    original = PEND_ALL_REQUESTS | 0x20
    monkeypatch.setattr(
        esc4.FakeWriter,
        "present_values",
        {**esc4.PRESENT, ENROLLMENT_FLAG_ATTRIBUTE: (str(original),)},
    )
    monkeypatch.setattr(esc4.FakeWriter, "fail_after_write", -1)
    context = esc4._context(
        tmp_path,
        dict(esc4.BASE_VALUES) | {"MAP_BYPASS": "true"},
        entry=esc4._entry(enrollment_flags=original),
    )
    try:
        request = esc4.FakeRequestService(error=ConfigurationError("request failed"))
        with pytest.raises(ConfigurationError, match="request failed"):
            esc4._service(request).run(context)
        assert context.workspace.open_modifications() == ()
        assert esc4.FakeWriter.last.writes[0][ENROLLMENT_FLAG_ATTRIBUTE] == (
            str(NO_SECURITY_EXTENSION | 0x20),
        )
        assert esc4.FakeWriter.last.writes[1][ENROLLMENT_FLAG_ATTRIBUTE] == (str(original),)
    finally:
        context.workspace.close()


@pytest.mark.parametrize("existing_flag", [0, NO_SECURITY_EXTENSION])
def test_esc4_name_flag_only_access_cannot_add_esc9(tmp_path, monkeypatch, existing_flag):
    monkeypatch.setattr(esc4.FakeWriter, "last", None)
    context = esc4._context(
        tmp_path,
        dict(esc4.BASE_VALUES) | {"MAP_BYPASS": "true", "DRY_RUN": "true"},
        entry=esc4._entry(
            eku=(CLIENT_AUTH_OID,),
            enrollment_flags=existing_flag,
            control_object=PKI_CERTIFICATE_NAME_FLAG_GUID,
        ),
    )
    try:
        if existing_flag:
            # No enrollment-flag write is necessary when the bit is already set.
            assert esc4._service().run(context).status == "dry-run"
        else:
            with pytest.raises(ConfigurationError, match="MAP_BYPASS needs confirmed"):
                esc4._service().run(context)
        assert esc4.FakeWriter.last is None
    finally:
        context.workspace.close()
