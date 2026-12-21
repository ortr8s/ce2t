import json
import subprocess
import sys

import pytest

from ce2t import __main__ as entry
from ce2t.shell.interactive_shell import InteractiveShell


def test_entry_point_runs_a_worker_module_the_way_a_frozen_build_invokes_it() -> None:
    # The frozen binary receives exactly this argv from the worker call sites.
    result = subprocess.run(  # noqa: S603 - fixed argv, this interpreter and package
        [sys.executable, "-m", "ce2t", "-m", "ce2t.transport.http_endpoint"],
        input="{}",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert result.returncode == 0
    assert json.loads(result.stdout)["errors"] == ["HTTP probe worker failed; details redacted"]


def _record_and_close(started: list[bool]):
    def run(shell: InteractiveShell) -> None:
        started.append(True)
        shell.context.close()

    return run


def test_entry_point_starts_the_shell_without_worker_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = []
    monkeypatch.setattr(sys, "argv", ["ce2t"])
    # The real run() closes the session in a finally; a stub has to do it too.
    monkeypatch.setattr(InteractiveShell, "run", _record_and_close(started))

    entry.main()

    assert started == [True]


def test_entry_point_does_not_dispatch_modules_outside_the_package(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = []
    monkeypatch.setattr(sys, "argv", ["ce2t", "-m", "json.tool"])
    monkeypatch.setattr(InteractiveShell, "run", _record_and_close(started))

    entry.main()

    assert started == [True]
