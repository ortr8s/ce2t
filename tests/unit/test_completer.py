import shlex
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
from ce2t.shell.completer import (
    COERCION_METHODS,
    TEMPLATE_CREATING_MODULES,
    ShellCompleter,
)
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
    assert texts(shell, "set c") == ["CA_HOST_NAME", "CA_IP"]
    assert texts(shell, "run ") == []
    assert texts(shell, "set DC_IP 1") == []


def test_set_and_unset_complete_option_names_and_replace_typed_prefix(shell) -> None:
    assert complete(shell, "set dc_") == [("DC_IP", -3), ("DC_HOST_NAME", -3)]
    assert "ESC3_TARGET" not in texts(shell, "unset ")
    assert "CA_HOST_NAME" in texts(shell, "unset ")
    assert "TEMPLATE" not in texts(shell, "set ")


def test_selected_module_options_are_completed(shell) -> None:
    shell.context.select_module("exploit/test")

    assert texts(shell, "set T") == ["TLS_VERIFY", "TLS_CA_CERT", "TEMPLATE"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("set use_ldaps ", ["true", "false"]),
        ("set TLS_VERIFY f", ["false"]),
        ("set ENCRYPT_PFX ", ["true", "false"]),
        ("set AUTH_METHOD ", ["password", "ntlm_hash", "kerberos"]),
        ("set METHOD ", ["schannel", "pkinit"]),
        ("set SAN ", ["csr", "attribute", "both"]),
        ("set SAN a", ["attribute"]),
        ("set PROTOCOL ", ["icpr", "wcce"]),
        ("set OPERATION p", ["PUBLISH_TEMPLATE"]),
        ("set COERCE ", ["auto", "listen"]),
        ("set AUTO ", ["true", "false"]),
        ("set GRANT_ENROLL ", ["true", "false"]),
        ("set SMB2_SUPPORT ", ["true", "false"]),
        ("set RECOVER_NT_HASH ", ["true", "false"]),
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
    assert texts(shell, "show w") == ["workspaces"]
    assert texts(shell, "show data ") == ["all", "ca", "template", "export"]
    assert texts(shell, "workspace ") == ["new", "load", "list"]
    assert texts(shell, "workspace load ") == ["default", "lab"]
    assert texts(shell, "workspace new ") == []


def test_show_finding_completes_known_finding_ids(shell) -> None:
    finding = ESC1Check().evaluate(snapshot_factory())[0]
    shell.context.latest_findings = [finding, replace(finding, id="other-id")]

    assert texts(shell, "show finding ") == [finding.id, "other-id"]
    assert texts(shell, "show finding oth") == ["other-id"]


def test_methods_completes_one_coercion_method_after_the_last_comma(shell) -> None:
    assert texts(shell, "set METHODS ") == list(COERCION_METHODS)
    assert complete(shell, "set METHODS petitpotam,") == [
        ("petitpotam,printerbug", -11),
        ("petitpotam,dfscoerce", -11),
        ("petitpotam,shadowcoerce", -11),
        ("petitpotam,mseven", -11),
    ]
    assert texts(shell, "set METHODS petitpotam,ms") == ["petitpotam,mseven"]
    assert texts(shell, "set METHODS mseven,printerbug,") == [
        "mseven,printerbug,petitpotam",
        "mseven,printerbug,dfscoerce",
        "mseven,printerbug,shadowcoerce",
    ]


def test_finding_id_completes_the_same_ids_as_show_finding(shell) -> None:
    finding = ESC1Check().evaluate(snapshot_factory())[0]
    shell.context.latest_findings = [finding, replace(finding, id="other-id")]

    assert texts(shell, "set FINDING_ID ") == [finding.id, "other-id"]
    assert texts(shell, "set finding_id oth") == ["other-id"]


def test_ca_and_template_complete_names_of_the_latest_scan(shell) -> None:
    assert texts(shell, "set CA ") == []

    shell.context.workspace.save_assessment(snapshot_factory(), [], "scan/all")

    assert texts(shell, "set CA ") == ["TEST-CA"]
    assert texts(shell, "set TEMPLATE ") == ["ESC1"]
    assert texts(shell, "show data template ") == ["ESC1"]
    assert texts(shell, "show data ca ") == []


def test_a_module_that_creates_its_template_completes_no_template_name(tmp_path: Path) -> None:
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    shell = InteractiveShell(context, renderer=None, secret_reader=lambda _: "")
    try:
        context.workspace.save_assessment(snapshot_factory(), [], "scan/all")
        names = {module.name for module in context.module_registry.all()}
        assert names >= TEMPLATE_CREATING_MODULES

        context.select_module("exploit/esc5")
        assert texts(shell, "set TEMPLATE ") == []

        context.select_module("exploit/esc4")
        assert texts(shell, "set TEMPLATE ") == ["ESC1"]
    finally:
        context.close()


def test_set_completes_the_values_and_the_names_of_key_value_pairs(shell) -> None:
    assert texts(shell, "set USE_LDAPS=") == ["USE_LDAPS=true", "USE_LDAPS=false"]
    assert texts(shell, "set use_ldaps=f") == ["use_ldaps=false"]
    assert texts(shell, "set METHODS=petitpotam,ms") == ["METHODS=petitpotam,mseven"]
    assert texts(shell, "set DC_IP=10.0.0.5 TLS_VER") == ["TLS_VERIFY"]
    assert "AUTH_METHOD" in texts(shell, "set DC_IP=10.0.0.5 ")


def test_export_completes_its_only_subject(shell) -> None:
    assert texts(shell, "export ") == ["options"]
    assert "export" in texts(shell, "")


@pytest.mark.parametrize(
    "prefix",
    ["set SUBJECT='Jane Doe' ", 'set SUBJECT="Jane Doe" ', r"set SUBJECT=Jane\ Doe "],
)
def test_pair_names_complete_after_a_value_containing_spaces(shell, prefix: str) -> None:
    assert complete(shell, prefix + "TLS_VER") == [("TLS_VERIFY", -7)]


@pytest.mark.parametrize("name", ["Example CA", "Example's CA", r"Example\CA"])
@pytest.mark.parametrize(
    "prefix",
    ["set CA=Ex", "set CA='Ex", 'set CA="Ex', "set CA Ex", "set CA 'Ex", 'set CA "Ex'],
)
def test_completed_ca_values_round_trip_through_the_shell_parser(shell, name: str, prefix: str):
    snapshot = snapshot_factory()
    authority = replace(snapshot.certificate_authorities[0], name=name)
    snapshot = replace(snapshot, certificate_authorities=(authority,))
    shell.context.workspace.save_assessment(snapshot, [], "scan/all")

    [(replacement, start)] = complete(shell, prefix)
    completed = prefix[:len(prefix) + start] + replacement

    expected = ["set", f"CA={name}"] if "CA=" in prefix else ["set", "CA", name]
    assert shlex.split(completed) == expected


@pytest.mark.parametrize("prefix", ["set CA='Example ", 'set CA="Example ', r"set CA=Example\ "])
def test_completion_keeps_spaces_inside_the_current_value(shell, prefix: str) -> None:
    snapshot = snapshot_factory()
    authority = replace(snapshot.certificate_authorities[0], name="Example CA")
    snapshot = replace(snapshot, certificate_authorities=(authority,))
    shell.context.workspace.save_assessment(snapshot, [], "scan/all")

    [(replacement, start)] = complete(shell, prefix)

    assert shlex.split(prefix[:len(prefix) + start] + replacement) == ["set", "CA=Example CA"]
