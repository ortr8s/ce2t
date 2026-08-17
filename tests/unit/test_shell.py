from __future__ import annotations

from io import StringIO
from pathlib import Path

from rich.console import Console

from ce2t.application.runtime_context import RuntimeContext
from ce2t.config.settings import Settings
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.interactive_shell import InteractiveShell


class DisconnectedSession:
    connected = False

    def disconnect(self) -> None:
        pass


def _shell(tmp_path: Path):
    output = StringIO()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path), session_manager=DisconnectedSession()
    )
    renderer = ConsoleRenderer(Console(file=output, force_terminal=False, color_system=None))
    shell = InteractiveShell(context, renderer, secret_reader=lambda _: "temporary-secret")
    return shell, context, output


def test_prompt_uses_canonical_name(tmp_path: Path) -> None:
    shell, context, _ = _shell(tmp_path)
    try:
        assert shell.prompt() == "ce2t > "
        shell.dispatch("use scan/all")
        assert shell.prompt() == "ce2t (scan/all) > "
    finally:
        context.close()


def test_secret_set_is_rejected_without_echoing_value(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("set PASSWORD should-never-appear")
        assert "should-never-appear" not in output.getvalue()
        assert "cannot be set or stored" in output.getvalue()
    finally:
        context.close()


def test_run_requires_explicit_connection(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use scan/all")
        shell.dispatch("run")
        assert "Not connected; run connect first" in output.getvalue()
    finally:
        context.close()
