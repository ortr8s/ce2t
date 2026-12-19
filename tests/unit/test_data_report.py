"""The collected-data report: a certipy-style text view of one snapshot, without findings."""

import asyncio
import errno
import os
import shlex
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
from io import StringIO
from pathlib import Path

import pytest
from conftest import snapshot_factory
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output import DummyOutput
from rich.console import Console
from test_ca_policy import ace, descriptor

from ce2t.application.data_report import collected_data_report
from ce2t.application.outputs import create_private_atomic
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.pager import viewer
from ce2t.shell.session_context import RuntimeContext


def _snapshot():
    snapshot = snapshot_factory()
    authority = replace(
        snapshot.certificate_authorities[0],
        service_policy=CAServicePolicy(
            security=descriptor(ace("S-1-5-11")),
            policy_module="CertificateAuthority_MicrosoftDefault.Policy",
            request_disposition=0x101,
            edit_flags=0x00040000,
            interface_flags=0x641,
        ),
    )
    return replace(snapshot, certificate_authorities=(authority,))


def _lines(text: str) -> dict[str, str]:
    return {
        key.strip(): value.strip()
        for key, _, value in (line.partition(" : ") for line in text.splitlines())
        if value
    }


def test_full_report_lists_every_section_in_certipy_layout() -> None:
    text = collected_data_report(_snapshot())

    assert [line for line in text.splitlines() if not line.startswith(" ")] == [
        "Collection",
        "Certificate Authorities",
        "Certificate Templates",
        "PKI Objects",
        "Principals",
    ]
    # Entries are indexed and every colon sits in the same column.
    assert "  0\n    CA Name                             : TEST-CA" in text
    assert {line.index(" : ") for line in text.splitlines() if " : " in line} == {39}
    fields = _lines(text)
    assert fields["Request Disposition"] == "Issue, PendingFirst (0x00000101)"
    assert fields["User Specified SAN"] == "Enabled (0x00040000)"
    assert fields["Enforce Encryption for Requests"] == "Enabled (0x00000641)"
    assert fields["Enroll"] == "Authenticated Users (S-1-5-11)"
    assert fields["Certificate Name Flag"] == "EnrolleeSuppliesSubject"
    assert "Finding" not in text and "ESC1:" not in text


def test_scopes_narrow_the_report() -> None:
    snapshot = _snapshot()

    authorities = collected_data_report(snapshot, "ca")
    template = collected_data_report(snapshot, "template", "esc1")

    assert authorities.startswith("Certificate Authorities\n")
    assert "Template Name" not in authorities
    assert template.startswith("Certificate Templates\n") and "CA Name" not in template
    assert _lines(template)["Certificate Authorities"] == "TEST-CA"
    with pytest.raises(ConfigurationError, match="No collected template is named Missing"):
        collected_data_report(snapshot, "template", "Missing")


def test_signed_directory_flags_are_named_not_printed_negative() -> None:
    snapshot = snapshot_factory(name_flags=-2113929216)  # 0x82000000 as AD returns it

    text = collected_data_report(snapshot, "template", "ESC1")

    assert "SubjectAltRequireUpn" in text and "SubjectRequireDirectoryPath" in text
    assert "0x-" not in text


@pytest.fixture
def shell(tmp_path: Path, monkeypatch):
    context = RuntimeContext(Settings(workspace_root=tmp_path / "workspaces"))
    output = StringIO()
    viewed: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "ce2t.shell.commands.view", lambda text, title: viewed.append((text, title))
    )
    shell = InteractiveShell(context, ConsoleRenderer(Console(file=output, width=200)))
    yield shell, context, output, viewed
    context.close()


def test_show_data_needs_a_scan_first(shell) -> None:
    instance, _, output, viewed = shell

    instance.dispatch("show data")

    assert "holds no collected data" in output.getvalue()
    assert viewed == []


@pytest.mark.parametrize(
    ("line", "starts", "title"),
    [
        ("show data", "Collection\n", "all"),
        ("show data all", "Collection\n", "all"),
        ("show data ca", "Certificate Authorities\n", "ca"),
        ("show data template ESC1", "Certificate Templates\n", "template ESC1"),
    ],
)
def test_show_data_opens_the_viewer_without_a_module(shell, line, starts, title) -> None:
    instance, context, _, viewed = shell
    context.workspace.save_assessment(_snapshot(), [], "scan/all")

    instance.dispatch(line)

    assert context.current_module is None
    assert viewed[0][0].startswith(starts)
    assert viewed[0][1].endswith(title)


@pytest.mark.parametrize("line", ["show data nonsense", "show data template", "show data ca x"])
def test_show_data_rejects_other_arguments(shell, line) -> None:
    instance, context, output, viewed = shell
    context.workspace.save_assessment(_snapshot(), [], "scan/all")

    instance.dispatch(line)

    assert "Usage: show data [all|ca|template <name>|export [directory]]" in output.getvalue()
    assert viewed == []


def test_show_data_export_writes_the_full_report(shell, tmp_path: Path) -> None:
    instance, context, output, viewed = shell
    context.workspace.save_assessment(_snapshot(), [], "scan/all")
    chosen = tmp_path / "reports"
    chosen.mkdir()

    instance.dispatch("show data export")
    instance.dispatch(f"show data export {shlex.quote(str(chosen))}")
    instance.dispatch(f"show data export {shlex.quote(str(tmp_path / 'missing'))}")

    for directory in (context.workspace.directory, chosen):
        (report,) = directory.glob("*_ce2t_data.txt")
        datetime.strptime(report.name.split("_")[0], "%Y%m%d%H%M%S")
        assert report.read_text() == collected_data_report(_snapshot())
        assert str(report) in output.getvalue().replace("\n", "")
    assert "is not an existing directory" in output.getvalue()
    assert viewed == []


@pytest.fixture
def plain_export(shell, monkeypatch):
    instance, context, output, _ = shell
    base = snapshot_factory(complete=False)
    empty = replace(
        base,
        certificate_authorities=(),
        certificate_templates=(),
        publications=(),
        principals=(),
        current_principal=replace(base.current_principal, token_sids=frozenset()),
        collection_errors=("Zażółć\ttekst\x00",),
    )
    monkeypatch.setattr(context.workspace, "latest_snapshot", lambda: empty)
    return instance, context.workspace.directory, output


def test_export_writes_private_sanitized_utf8(plain_export) -> None:
    instance, directory, output = plain_export
    instance.dispatch("show data export")
    (path,) = directory.glob("*_ce2t_data.txt")
    expected = Path(__file__).with_name("fixtures") / "empty-report.txt"
    assert path.read_bytes() == expected.read_text(encoding="utf-8").encode()
    assert "Collected data written to" in output.getvalue()
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


@pytest.fixture(params=["disk-full", "interrupted"])
def failed_export(plain_export, monkeypatch, request):
    instance, directory, output = plain_export
    attempted = []

    @contextmanager
    def failing_file(path, label):
        with create_private_atomic(path, label) as handle:

            class Writer:
                def write(self, data):
                    attempted.append(path)
                    if request.param == "disk-full":
                        raise OSError(errno.ENOSPC, "No space left on device")
                    handle.write(data[:4])
                    raise InterruptedError("Interrupted write")

            yield Writer()

    monkeypatch.setattr("ce2t.shell.commands.create_private_atomic", failing_file)
    instance.dispatch("show data export")
    (path,) = attempted
    assert path.parent == directory
    return path, output.getvalue()


def test_export_io_error_never_reports_success(failed_export) -> None:
    _, output = failed_export
    assert "[E]" in output
    assert "Collected data written to" not in output


def test_failed_export_leaves_no_final_file(failed_export) -> None:
    path, _ = failed_export
    assert not path.exists(), f"Failed export left {path.stat().st_size} bytes at the final path"


@pytest.mark.parametrize(
    ("keys_sent", "start", "expected"),
    [
        pytest.param("G", 0, 199, id="end"),
        pytest.param("g", 50, 0, id="top"),
        pytest.param("/line 150\r", 0, 150, id="search"),
        pytest.param("", 42, 42, id="quit"),
    ],
)
def test_viewer_navigation(keys_sent: str, start: int, expected: int) -> None:
    text = "\n".join(f"line {number}" for number in range(200))
    with create_pipe_input() as keys:
        application = viewer(text, "title", input=keys, output=DummyOutput())
        area = application.layout.current_buffer
        area.cursor_position = area.document.translate_row_col_to_index(start, 0)
        assert area.document.cursor_position_row == start
        keys.send_text(keys_sent + "q")

        async def run_viewer() -> None:
            await asyncio.wait_for(application.run_async(), timeout=5)

        asyncio.run(run_viewer())

    assert application.layout.current_buffer is area
    assert area.read_only() and area.text == text
    assert area.document.current_line == f"line {expected}"
