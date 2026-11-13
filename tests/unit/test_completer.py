from dataclasses import replace
from pathlib import Path

import pytest
from conftest import snapshot_factory
from prompt_toolkit.completion import CompleteEvent
from prompt_toolkit.document import Document

from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.config.settings import Settings
from ce2t.modules.base import BaseModule, ModuleOption
from ce2t.modules.registry import ModuleRegistry
from ce2t.shell.completer import ShellCompleter
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext


class OptionModule(BaseModule):
    name = "exploit/test"
    description = "Module with options"
    options = (ModuleOption("TEMPLATE"),)

    def run(self, context):
        raise NotImplementedError


@pytest.fixture
def shell(tmp_path: Path):
    registry = ModuleRegistry([OptionModule()])
    context = RuntimeContext(Settings(workspace_root=tmp_path), module_registry=registry)
    shell = InteractiveShell(context, renderer=None, secret_reader=lambda _: "")
    yield shell
    context.close()


def complete(shell: InteractiveShell, text: str) -> list[tuple[str, int]]:
    completer = shell.session.completer
    assert isinstance(completer, ShellCompleter)
    return [
        (completion.text, completion.start_position)
        for completion in completer.get_completions(Document(text), CompleteEvent())
    ]


def texts(shell: InteractiveShell, text: str) -> list[str]:
    return [value for value, _ in complete(shell, text)]


def test_first_word_completes_commands_case_insensitively(shell) -> None:
    assert texts(shell, "") == [command.name for command in shell.registry.all()]
    assert complete(shell, "CO") == [("connect", -2)]


def test_arguments_are_not_completed_with_command_names(shell) -> None:
    assert texts(shell, "set c") == ["CA_TLS_CERT", "CA_HOST_NAME", "CA_IP"]
    assert texts(shell, "run ") == []
    assert texts(shell, "set DC_IP 1") == []


def test_set_and_unset_complete_option_names_and_replace_typed_prefix(shell) -> None:
    assert complete(shell, "set dc_") == [("DC_IP", -3), ("DC_HOST_NAME", -3)]
    assert "ESC3_TARGET" in texts(shell, "unset ")
    assert "TEMPLATE" not in texts(shell, "set ")


def test_selected_module_options_are_completed(shell) -> None:
    shell.context.select_module("exploit/test")

    assert texts(shell, "set T") == ["TLS_VERIFY", "TEMPLATE"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("set use_ldaps ", ["true", "false"]),
        ("set TLS_VERIFY f", ["false"]),
        ("set ENCRYPT_PFX ", ["true", "false"]),
        ("set AUTH_METHOD ", ["password", "ntlm_hash"]),
        ("set DOMAIN ", []),
    ],
)
def test_set_completes_values_of_closed_options(shell, text, expected) -> None:
    assert texts(shell, text) == expected


def test_use_show_and_workspace_complete_their_arguments(shell) -> None:
    shell.context.switch_workspace("lab")

    assert texts(shell, "use ") == ["exploit/test"]
    assert texts(shell, "show f") == ["findings", "finding"]
    assert texts(shell, "show d") == ["data"]
    assert texts(shell, "show data ") == ["all", "ca", "template", "export"]
    assert texts(shell, "workspace ") == ["new", "load", "list"]
    assert texts(shell, "workspace load ") == ["default", "lab"]
    assert texts(shell, "workspace new ") == []


def test_show_finding_completes_known_finding_ids(shell) -> None:
    finding = ESC1Check().evaluate(snapshot_factory())[0]
    shell.context.latest_findings = [finding, replace(finding, id="other-id")]

    assert texts(shell, "show finding ") == [finding.id, "other-id"]
    assert texts(shell, "show finding oth") == ["other-id"]
