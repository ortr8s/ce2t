"""One format per kind of message: [E] red, [W] yellow, [S] green, [*] for progress."""

from dataclasses import replace
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console
from test_exploit_esc8 import BASE_VALUES
from test_exploit_esc8 import context as relay_context

from ce2t.application.contract import ModuleResult
from ce2t.application.exploit.esc8 import ExploitEsc8Service
from ce2t.config.settings import Settings
from ce2t.modules.base import BaseModule, ModuleOption
from ce2t.modules.registry import ModuleRegistry
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext

RED, GREEN, YELLOW = "\x1b[31m", "\x1b[32m", "\x1b[33m"


def _renderer(color: bool = False) -> tuple[ConsoleRenderer, StringIO]:
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=color,
        color_system="standard" if color else None,
        no_color=not color,
        width=200,
    )
    return ConsoleRenderer(console), output


@pytest.mark.parametrize(
    ("kind", "tag", "color"),
    [("error", "[E]", RED), ("warning", "[W]", YELLOW), ("success", "[S]", GREEN)],
)
def test_each_kind_has_its_prefix_and_colour(kind, tag, color) -> None:
    renderer, output = _renderer(color=True)

    getattr(renderer, kind)("something happened")

    assert output.getvalue().startswith(f"{color}{tag} something happened")


def test_progress_is_uncoloured_with_a_prefix_on_every_line() -> None:
    renderer, output = _renderer(color=True)

    renderer.progress("Creating the object\nReading it back")

    assert output.getvalue() == "[*] Creating the object\n[*] Reading it back\n"


def test_a_warning_reported_as_progress_is_shown_as_a_warning() -> None:
    renderer, output = _renderer()

    renderer.progress("[WARNING]: restoration is not confirmed")

    assert output.getvalue() == "[W] restoration is not confirmed\n"


class Reporter(BaseModule):
    name = "cert/reporter"
    description = "Returns a prepared result"
    requires_session = False
    options = (ModuleOption(name="STATUS", default="ok"),)

    def run(self, context) -> ModuleResult:
        context.progress("Working")
        return ModuleResult(
            status=context.values.get("STATUS", "ok"),
            messages=("First line", "[WARNING]: something to check"),
        )


@pytest.mark.parametrize(
    ("status", "lines"),
    [
        ("ok", ["[*] Working", "[S] First line", "[W] something to check"]),
        ("error", ["[*] Working", "[E] First line", "[W] something to check"]),
        ("pending", ["[*] Working", "[W] First line", "[W] something to check"]),
        # A dry run prints its plan as before, untouched.
        ("dry-run", ["[*] Working", "First line", "[WARNING]: something to check"]),
    ],
)
def test_run_formats_result_lines_by_outcome(tmp_path: Path, status, lines) -> None:
    renderer, output = _renderer()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path), module_registry=ModuleRegistry([Reporter()])
    )
    shell = InteractiveShell(context, renderer)
    try:
        shell.dispatch("use cert/reporter")
        shell.dispatch(f"set STATUS {status}")
        output.truncate(0)
        output.seek(0)
        shell.dispatch("run")
    finally:
        context.close()

    assert output.getvalue().splitlines() == lines


def test_shell_errors_carry_the_error_prefix(tmp_path: Path) -> None:
    renderer, output = _renderer()
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    shell = InteractiveShell(context, renderer)
    try:
        shell.dispatch("nonsense")
        shell.dispatch("run")
    finally:
        context.close()

    assert output.getvalue().splitlines() == [
        "[E] Unknown command: nonsense",
        "[E] No module selected",
    ]


def test_a_real_relay_run_does_not_print_the_plan(tmp_path: Path) -> None:
    from test_exploit_esc8 import FakeRelay

    progress: list[str] = []

    def run(values):
        base = relay_context(tmp_path, values)
        try:
            return ExploitEsc8Service(relay=FakeRelay()).run(
                replace(base, progress=progress.append)
            )
        finally:
            base.workspace.close()

    planned = run({**BASE_VALUES, "DRY_RUN": "true"})
    executed = run(BASE_VALUES)

    assert any("Bind an SMB relay" in line for line in planned.messages)
    assert executed.status == "ok"
    assert not any("Bind an SMB relay" in line for line in (*progress, *executed.messages))


def test_an_interactive_session_writes_plain_lines_while_progress_is_prefixed(
    tmp_path: Path,
) -> None:
    class Session(BaseModule):
        name = "cert/session"
        description = "Opens a session of its own"
        requires_session = False

        def run(self, context) -> ModuleResult:
            context.progress("Binding with the certificate")
            context.write("Commands:\n  help")
            return ModuleResult(status="ok")

    renderer, output = _renderer()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path), module_registry=ModuleRegistry([Session()])
    )
    shell = InteractiveShell(context, renderer)
    try:
        shell.dispatch("use cert/session")
        output.truncate(0)
        output.seek(0)
        shell.dispatch("run")
    finally:
        context.close()

    assert output.getvalue().splitlines() == [
        "[*] Binding with the certificate",
        "Commands:",
        "  help",
    ]
