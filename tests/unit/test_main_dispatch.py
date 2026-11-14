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


def test_entry_point_starts_the_shell_without_worker_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = []
    monkeypatch.setattr(sys, "argv", ["ce2t"])
    monkeypatch.setattr(InteractiveShell, "run", lambda self: started.append(True))

    entry.main()

    assert started == [True]


def test_entry_point_does_not_dispatch_modules_outside_the_package(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = []
    monkeypatch.setattr(sys, "argv", ["ce2t", "-m", "json.tool"])
    monkeypatch.setattr(InteractiveShell, "run", lambda self: started.append(True))

    entry.main()

    assert started == [True]
