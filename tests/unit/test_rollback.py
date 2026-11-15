from __future__ import annotations

from pathlib import Path

import pytest
from test_exploit_esc4 import (
    BASE_VALUES,
    FakeWriter,
    _context,
    _reset_writer,  # noqa: F401 - imported autouse fixture
    _service,
)

from ce2t.application.exploit.rollback import RollbackService
from ce2t.exceptions import ConfigurationError
from ce2t.models.constants import (
    CERTIFICATE_NAME_FLAG_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
    SERVER_AUTH_OID,
)
from ce2t.modules.exploit.rollback import RollbackModule

TEMPLATE_DN = (
    "CN=ESC1,CN=Certificate Templates,CN=Public Key Services,CN=Services,"
    "CN=Configuration,DC=example,DC=test"
)


def _weakened(tmp_path: Path) -> None:
    """Leave one applied, unrestored modification in the workspace."""
    context = _context(tmp_path, dict(BASE_VALUES) | {"AUTO": "false"})
    try:
        _service().run(context)
    finally:
        context.workspace.close()


def test_nothing_recorded_is_reported_and_writes_nothing(tmp_path: Path) -> None:
    context = _context(tmp_path, {"DRY_RUN": "false"})
    try:
        result = RollbackService(writer_factory=FakeWriter).run(context)
    finally:
        context.workspace.close()
    assert result.status == "ok"
    assert result.messages == ("No unrestored modifications are recorded.",)
    assert FakeWriter.last is None


def test_the_dry_run_lists_the_records_without_restoring(tmp_path: Path) -> None:
    _weakened(tmp_path)
    FakeWriter.last = None
    context = _context(tmp_path, {})
    try:
        result = RollbackService(writer_factory=FakeWriter).run(context)
        assert len(context.workspace.open_modifications()) == 1
    finally:
        context.workspace.close()
    assert result.status == "dry-run"
    assert FakeWriter.last is None
    joined = "\n".join(result.messages)
    assert result.messages[0].startswith("Plan for 1 unrestored modification(s)")
    assert f"{CERTIFICATE_NAME_FLAG_ATTRIBUTE}=0" in joined
    assert result.messages[-1] == "Set DRY_RUN false to execute."


def test_restoring_writes_the_recorded_values_and_closes_the_record(tmp_path: Path) -> None:
    _weakened(tmp_path)
    context = _context(tmp_path, {"DRY_RUN": "false"})
    try:
        result = RollbackService(writer_factory=FakeWriter).run(context)
        assert context.workspace.open_modifications() == ()
    finally:
        context.workspace.close()
    writer = FakeWriter.last
    assert writer is not None and writer.opened and writer.closed
    assert writer.writes == [{
        CERTIFICATE_NAME_FLAG_ATTRIBUTE: ("0",),
        EXTENDED_KEY_USAGE_ATTRIBUTE: (SERVER_AUTH_OID,),
    }]
    assert result.status == "ok"
    assert any("restored to its recorded values" in message for message in result.messages)


def test_restoring_does_not_need_the_object_to_be_in_the_last_scan(tmp_path: Path) -> None:
    """The recovery path writes by the recorded DN, so a stale scan cannot block it."""
    _weakened(tmp_path)
    context = _context(tmp_path, {"DRY_RUN": "false"}, entry=None)
    try:
        result = RollbackService(writer_factory=FakeWriter).run(context)
        assert context.workspace.open_modifications() == ()
    finally:
        context.workspace.close()
    assert result.status == "ok"
    assert FakeWriter.last is not None
    assert FakeWriter.last.writes[0][CERTIFICATE_NAME_FLAG_ATTRIBUTE] == ("0",)


def test_records_are_restored_newest_first(tmp_path: Path) -> None:
    context = _context(tmp_path, {"DRY_RUN": "false"})
    try:
        context.workspace.record_modification(
            "exploit/esc4", TEMPLATE_DN, "ESC1",
            {CERTIFICATE_NAME_FLAG_ATTRIBUTE: ("0",)},
            {CERTIFICATE_NAME_FLAG_ATTRIBUTE: ("1",)},
        )
        context.workspace.record_modification(
            "exploit/esc4", TEMPLATE_DN, "ESC1",
            {CERTIFICATE_NAME_FLAG_ATTRIBUTE: ("1",)},
            {CERTIFICATE_NAME_FLAG_ATTRIBUTE: ("9",)},
        )
        RollbackService(writer_factory=FakeWriter).run(context)
        assert context.workspace.open_modifications() == ()
    finally:
        context.workspace.close()
    writer = FakeWriter.last
    assert writer is not None
    # The second record is undone first, so the object ends at the original value.
    assert writer.writes == [
        {CERTIFICATE_NAME_FLAG_ATTRIBUTE: ("1",)},
        {CERTIFICATE_NAME_FLAG_ATTRIBUTE: ("0",)},
    ]


def test_a_failed_restore_keeps_the_record_and_reports_the_values(tmp_path: Path) -> None:
    _weakened(tmp_path)
    FakeWriter.fail_after_write = 0
    context = _context(tmp_path, {"DRY_RUN": "false"})
    try:
        result = RollbackService(writer_factory=FakeWriter).run(context)
        records = context.workspace.open_modifications()
        assert len(records) == 1
        assert records[0].state == "restore_failed"
        assert "insufficient access rights" in records[0].detail
    finally:
        context.workspace.close()
    assert result.status == "error"
    joined = "\n".join(result.messages)
    assert "could not be restored" in joined
    assert f"{CERTIFICATE_NAME_FLAG_ATTRIBUTE}=0" in joined


def test_a_malformed_dry_run_option_is_refused(tmp_path: Path) -> None:
    _weakened(tmp_path)
    context = _context(tmp_path, {"DRY_RUN": "later"})
    try:
        with pytest.raises(ConfigurationError, match="DRY_RUN must be true or false"):
            RollbackService(writer_factory=FakeWriter).run(context)
    finally:
        context.workspace.close()


def test_the_module_requires_no_options() -> None:
    assert RollbackModule().validate({}) == []
    assert RollbackModule().name == "exploit/rollback"
