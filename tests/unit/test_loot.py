"""Default output names in the workspace folder and the registry of written files (loot)."""

from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console
from test_cert_modules import _context, _issuing_enroller
from test_cert_retrieve import FakeRetriever, _saved_request
from test_certificate_codec import self_sign
from test_exploit_esc8 import BASE_VALUES
from test_exploit_esc8 import run as run_relay

from ce2t.application.cert.request import CertRequestService
from ce2t.application.cert.retrieve import CertRetrieveService
from ce2t.application.contract import Artifact, ModuleResult
from ce2t.application.outputs import principal_file_stem
from ce2t.codecs.certificate import build_request, private_key_pem
from ce2t.config.settings import Settings
from ce2t.models.certificate import Disposition, EnrollmentOutcome
from ce2t.modules.base import BaseModule, ModuleOption
from ce2t.modules.registry import ModuleRegistry
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext

# File names -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("principal", "domain", "stem"),
    [
        ("administrator@example.com", "", "administrator_example"),
        ("Administrator@EXAMPLE.COM", "other.test", "administrator_example"),
        ("EXAMPLE\\clken", "", "clken_example"),
        ("clken", "example.com", "clken_example"),
        ("DC02$", "lab.com", "dc02_lab"),
        # A machine certificate names the host in DNS form, which already carries the domain.
        ("DC01.example.com", "example.com", "dc01_example"),
        # Only a name under this domain is a host name; these two are left whole.
        ("dc02.lab.test", "example.test", "dc02.lab.test_example"),
        ("john.smith", "example.com", "john.smith_example"),
        ("192.0.2.200", "example.test", "192.0.2.200_example"),
        ("../../etc/passwd", "", "etc_passwd"),
        ("", "", "certificate"),
    ],
)
def test_a_file_is_named_after_the_account_and_its_domain(principal, domain, stem) -> None:
    assert principal_file_stem(principal, domain) == stem


def test_cert_request_writes_to_the_workspace_folder_by_default(tmp_path: Path) -> None:
    values = {"CA": "test-ca", "TEMPLATE": "ESC1", "UPN": "administrator@example.test"}
    context = _context(tmp_path, values)
    try:
        first = CertRequestService(_issuing_enroller()).run(context)
        second = CertRequestService(_issuing_enroller()).run(context)
        directory = context.workspace.directory
    finally:
        context.workspace.close()

    assert first.artifacts[0].path == str(directory / "administrator_example.pfx")
    assert first.artifacts[0].principal == "administrator@example.test"
    # The same account again gets the next free name instead of failing on the first.
    assert second.artifacts[0].path == str(directory / "administrator_example_2.pfx")
    assert sorted(item.name for item in directory.glob("*.pfx")) == [
        "administrator_example.pfx",
        "administrator_example_2.pfx",
    ]


def test_cert_request_without_a_upn_is_named_after_the_connected_account(tmp_path: Path) -> None:
    context = _context(tmp_path, {"CA": "test-ca", "TEMPLATE": "ESC1"})
    try:
        result = CertRequestService(_issuing_enroller()).run(context)
    finally:
        context.workspace.close()

    assert Path(result.artifacts[0].path).name == "operator_example.pfx"


def test_output_still_chooses_the_path(tmp_path: Path) -> None:
    output = tmp_path / "chosen.pfx"
    values = {"CA": "test-ca", "TEMPLATE": "ESC1", "OUTPUT": str(output)}
    context = _context(tmp_path, values)
    try:
        result = CertRequestService(_issuing_enroller()).run(context)
        directory = context.workspace.directory
    finally:
        context.workspace.close()

    assert result.artifacts[0].path == str(output)
    assert list(directory.glob("*.pfx")) == []


def test_cert_retrieve_defaults_to_the_path_the_request_was_meant_for(tmp_path: Path) -> None:
    key_path, certificate = _saved_request(tmp_path)
    retriever = FakeRetriever(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=7, certificate=certificate)
    )
    context = _context(tmp_path, {"CA": "TEST-CA", "REQUEST_ID": "7", "KEY": str(key_path)})
    try:
        result = CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()

    # loot.pfx.key.pem was kept beside the PFX path cert/request had chosen.
    assert result.artifacts[0].path == str(tmp_path / "loot.pfx")
    assert result.artifacts[0].principal == "victim@example.test"


def test_a_relayed_certificate_is_named_after_the_issued_identity(tmp_path: Path) -> None:
    # The path is claimed from VICTIM before the relay, because a coerced authentication is
    # spent once. The CA issues to DC02$ of its own choosing, and the file follows it.
    result, _ = run_relay(tmp_path, {**BASE_VALUES, "VICTIM": "dc02.lab.test"})

    workspace = tmp_path / "ws" / "lab"
    assert Path(result.artifacts[0].path).name == "dc02_example.pfx"
    assert Path(result.artifacts[0].path).parent == workspace
    assert (workspace / "dc02_example.pfx").exists()
    assert not (workspace / "dc02_lab.pfx").exists()
    # The request key is inside the PFX on success, so no key file is left under either name.
    assert list(workspace.glob("*.key.pem")) == []


def test_cert_retrieve_is_named_after_the_identity_the_ca_issued(tmp_path: Path) -> None:
    csr, key = build_request("operator", "victim@example.test")
    key_path = tmp_path / "saved.pem"
    key_path.write_bytes(private_key_pem(key))
    retriever = FakeRetriever(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=7, certificate=self_sign(csr))
    )
    context = _context(tmp_path, {"CA": "TEST-CA", "REQUEST_ID": "7", "KEY": str(key_path)})
    try:
        result = CertRetrieveService(retriever).run(context)
        directory = context.workspace.directory
    finally:
        context.workspace.close()

    # Not request_7.pfx: the retrieved certificate names the account it was issued to.
    assert result.artifacts[0].path == str(directory / "victim_example.pfx")
    assert not (directory / "request_7.pfx").exists()


# The registry ---------------------------------------------------------------------------


class Producer(BaseModule):
    name = "cert/producer"
    description = "Writes a PFX and a key"
    requires_session = False
    options = (ModuleOption(name="NAME", default="loot"),)

    def __init__(self, directory: Path) -> None:
        self._directory = directory

    def run(self, context) -> ModuleResult:
        stem = context.values.get("NAME", "loot")
        pfx, key = self._directory / f"{stem}.pfx", self._directory / f"{stem}.key.pem"
        pfx.write_bytes(b"SECRET-PFX-BYTES")
        key.write_bytes(b"key")
        return ModuleResult(
            status="ok",
            artifacts=(
                Artifact(kind="PFX", path=str(pfx), detail="expires 2027", principal="a@lab.test"),
                Artifact(kind="KEY", path=str(key), principal="a@lab.test"),
            ),
        )


class Consumer(BaseModule):
    name = "cert/consumer"
    description = "Reads a PFX"
    requires_session = False
    options = (ModuleOption(name="PFX", required=True, artifact="PFX"),)

    def __init__(self) -> None:
        self.received: list[str] = []

    def run(self, context) -> ModuleResult:
        self.received.append(context.values["PFX"])
        return ModuleResult(status="ok")


@pytest.fixture
def lab(tmp_path: Path):
    files = tmp_path / "files"
    files.mkdir()
    consumer = Consumer()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path / "workspaces"),
        module_registry=ModuleRegistry([Producer(files), consumer]),
    )
    output = StringIO()
    answers: list[str] = []
    questions: list[str] = []

    def confirm(prompt: str) -> str:
        questions.append(prompt)
        return answers.pop(0)

    shell = InteractiveShell(
        context,
        ConsoleRenderer(Console(file=output, width=220, color_system=None)),
        confirm_reader=confirm,
    )
    shell.dispatch("use cert/producer")
    shell.dispatch("run")
    yield shell, context, output, consumer, files, answers, questions
    context.close()


def test_written_files_are_registered_with_their_account(lab) -> None:
    shell, context, output, _, files, _, _ = lab

    records = context.workspace.artifacts()

    assert [(item.id, item.kind, item.principal) for item in records] == [
        (1, "PFX", "a@lab.test"),
        (2, "KEY", "a@lab.test"),
    ]
    assert records[0].path == str(files / "loot.pfx")
    assert records[0].module_name == "cert/producer"
    assert "Registered as loot #1" in output.getvalue()
    # The registry holds where the file is, never what is in it.
    assert b"SECRET-PFX-BYTES" not in context.workspace.path.read_bytes()


def test_writing_the_same_path_again_keeps_its_entry(lab) -> None:
    shell, context, _, _, _, _, _ = lab

    shell.dispatch("run")

    assert [item.id for item in context.workspace.artifacts()] == [1, 2]


def test_show_loot_lists_the_registry_and_marks_missing_files(lab) -> None:
    shell, _, output, _, files, _, _ = lab
    (files / "loot.key.pem").unlink()

    shell.dispatch("show loot")

    rendered = output.getvalue()
    assert "Principal" in rendered and "a@lab.test" in rendered
    assert f"{files / 'loot.pfx'} " in rendered
    assert f"{files / 'loot.key.pem'} (missing)" in rendered


def test_a_loot_id_or_a_path_selects_the_file(lab) -> None:
    shell, _, _, consumer, files, _, _ = lab
    other = files / "elsewhere.pfx"
    other.write_bytes(b"x")

    shell.dispatch("use cert/consumer")
    shell.dispatch("set PFX 1")
    shell.dispatch("run")
    shell.dispatch(f"set PFX {other}")
    shell.dispatch("run")

    assert consumer.received == [str(files / "loot.pfx"), str(other)]


@pytest.mark.parametrize(
    ("value", "message"),
    [("9", "there is no loot #9"), ("2", "needs a PFX, but loot #2 is a KEY")],
)
def test_an_unusable_loot_id_is_refused(lab, value, message) -> None:
    shell, _, output, consumer, _, _, _ = lab

    shell.dispatch("use cert/consumer")
    shell.dispatch(f"set PFX {value}")
    shell.dispatch("run")

    assert message in output.getvalue()
    assert consumer.received == []


@pytest.mark.parametrize("by", ["id", "path"])
@pytest.mark.parametrize(("answer", "kept"), [("y", False), ("", True), ("n", True)])
def test_a_vanished_file_asks_to_be_removed_and_another_chosen(lab, by, answer, kept) -> None:
    shell, context, output, consumer, files, answers, questions = lab
    (files / "loot.pfx").unlink()
    answers.append(answer)

    shell.dispatch("use cert/consumer")
    shell.dispatch("set PFX " + ("1" if by == "id" else str(files / "loot.pfx")))
    shell.dispatch("run")

    assert len(questions) == 1 and "no longer exists on disk" in questions[0]
    assert "Remove it from the registry?" in questions[0]
    assert "the file of loot #1 is gone. Choose another" in output.getvalue()
    assert consumer.received == []
    assert (context.workspace.artifact(1) is not None) is kept
    # The other entry is untouched either way.
    assert context.workspace.artifact(2) is not None


def test_set_completes_loot_ids_of_the_right_kind(lab) -> None:
    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    shell, _, _, _, _, _, _ = lab
    shell.dispatch("use cert/consumer")
    completer = shell.session.completer

    found = [
        item.text for item in completer.get_completions(Document("set PFX "), CompleteEvent())
    ]

    assert found == ["1"]
