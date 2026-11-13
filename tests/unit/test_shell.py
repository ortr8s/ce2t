from __future__ import annotations

from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from ce2t.config.settings import Settings
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext


class DisconnectedSession:
    connected = False

    def disconnect(self) -> None:
        pass


class PlaintextSession(DisconnectedSession):
    def connect(self, settings, credentials):
        self.connected = True
        self.settings = settings
        credentials.clear()
        return type(
            "FakeDirectory",
            (),
            {"connected": True, "security_summary": "LDAP (UNENCRYPTED)"},
        )()


def _shell(tmp_path: Path, secret_reader=lambda _: "temporary-secret"):
    output = StringIO()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path), session_manager=DisconnectedSession()
    )
    renderer = ConsoleRenderer(Console(file=output, force_terminal=False, color_system=None))
    shell = InteractiveShell(context, renderer, secret_reader=secret_reader)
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


@pytest.mark.parametrize("option", ["PFX_PASSWORD", "AGENT_PFX_PASSWORD"])
def test_module_secrets_use_a_hidden_prompt(tmp_path: Path, option: str) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/auth" if option == "PFX_PASSWORD" else "use cert/request")
        assert shell.dispatch(f"set {option}")
        assert context.module_values[option] == "temporary-secret"
        shell.dispatch("show options")
        assert "temporary-secret" not in output.getvalue()
        assert "<redacted>" in output.getvalue()
        assert "temporary-secret" not in repr(context.independent_run_context())
    finally:
        context.close()


@pytest.mark.parametrize("option", ["PFX_PASSWORD", "AGENT_PFX_PASSWORD", "PASSWORD"])
def test_inline_secrets_are_rejected_and_excluded_from_history(tmp_path: Path, option: str):
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/request")
        line = f"set {option} do-not-retain"
        shell.session.history.append_string(line)
        assert shell.dispatch(line)
        assert "do-not-retain" not in output.getvalue()
        assert "do-not-retain" not in str(shell.session.history.get_strings())
        assert option not in context.module_values
        shell.session.history.append_string("show options")
        assert "show options" in shell.session.history.get_strings()
    finally:
        context.close()


@pytest.mark.parametrize("failure", ["database", "directory"])
def test_failed_workspace_load_preserves_the_working_workspace(tmp_path: Path, failure: str):
    shell, context, output = _shell(tmp_path)
    original = context.workspace
    if failure == "database":
        (tmp_path / "broken").mkdir()
        (tmp_path / "broken" / "workspace.sqlite3").write_bytes(b"invalid SQLite")
    else:
        (tmp_path / "broken").write_text("a file, not a directory")
    try:
        assert shell.dispatch("workspace load broken")
        assert "Error:" in output.getvalue()
        assert context.workspace is original
        assert context.workspace_name == "default"
        assert shell.dispatch("findings")
        assert shell.dispatch("workspace new working")
        assert context.workspace_name == "working"
    finally:
        context.close()


def test_whitespace_required_option_is_reported_before_running(tmp_path: Path):
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/auth")
        shell.dispatch('set PFX "   "')
        assert shell.dispatch("run")
        assert "Missing required options: PFX" in output.getvalue()
    finally:
        context.close()


@pytest.mark.parametrize(
    "line",
    ['set "PFX_PASSWORD" "do-not-retain"', 'set PFX_PASSWORD "do-not-retain',
     'set pfx_password do-not-retain'],
)
def test_secret_history_filter_works_before_module_selection(tmp_path: Path, line: str):
    shell, context, _ = _shell(tmp_path)
    try:
        shell.session.history.append_string(line)
        assert shell.session.history.get_strings() == []
    finally:
        context.close()


@pytest.mark.parametrize(
    "module", ["scan/all", "cert/request", "cert/retrieve", "cert/resubmit", "exploit/esc7"]
)
def test_run_requires_explicit_connection(tmp_path: Path, module: str) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch(f"use {module}")
        shell.dispatch("run")
        assert "Not connected; run connect first" in output.getvalue()
    finally:
        context.close()


def test_removed_verify_and_ca_audit_option_are_unavailable(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("help")
        shell.dispatch("show options")
        assert "verify" not in output.getvalue()
        assert "CA_AUDIT_USERNAME" not in output.getvalue()
        assert shell.registry.get("verify") is None
        shell.dispatch("verify esc3 target@example.test")
        assert "Unknown command: verify" in output.getvalue()
        shell.dispatch("set CA_AUDIT_USERNAME other@example.test")
        assert "Unknown connection option: CA_AUDIT_USERNAME" in output.getvalue()
        assert "CA_AUDIT_USERNAME" not in context.connection_values
        shell.dispatch("use scan/all")
        shell.dispatch("set CA_AUDIT_USERNAME other@example.test")
        assert "Unknown module option: CA_AUDIT_USERNAME" in output.getvalue()
    finally:
        context.close()


def test_assessment_rejects_changed_actor_before_prompt(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    context.session_manager.connected = True
    context.session_manager.identity = ("example.test", "original")
    context.connection_values.update(DOMAIN="example.test", USERNAME="different")
    try:
        shell.dispatch("use scan/all")
        shell.dispatch("run")
        assert "identity changed; reconnect" in output.getvalue()
        assert "temporary-secret" not in output.getvalue()
    finally:
        context.close()


def test_explicit_plaintext_ldap_prints_credential_exposure_warning(
    tmp_path: Path,
) -> None:
    session = PlaintextSession()
    output = StringIO()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path), session_manager=session
    )
    renderer = ConsoleRenderer(
        Console(file=output, force_terminal=False, color_system=None)
    )
    shell = InteractiveShell(
        context, renderer, secret_reader=lambda _: "temporary-secret"
    )
    try:
        shell.dispatch("set DC_IP 192.0.2.10")
        shell.dispatch("set DOMAIN example.test")
        shell.dispatch("set USERNAME operator")
        shell.dispatch("set USE_LDAPS false")
        shell.dispatch("connect")
        rendered = output.getvalue()
        assert "LDAP is unencrypted" in rendered
        assert "credentials and directory data may be exposed" in rendered
        assert not session.settings.use_ldaps
    finally:
        context.close()


def test_show_options_marks_required_and_optional_settings(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("show options")
        rows = {
            line.split("│")[1].strip(): line.split("│")[3].strip()
            for line in output.getvalue().splitlines()
            if line.count("│") >= 4 and line.split("│")[1].strip()
        }
        assert rows["DC_IP"] == rows["DC_HOST_NAME"] == "one of"
        assert rows["USERNAME"] == "yes"
        assert rows["DOMAIN"] == rows["CA_TLS_CERT"] == rows["CA_IP"] == "no"
        assert not {"TARGET", "SERVER_NAME", "CA_FILE", "CA_TARGET"} & rows.keys()
    finally:
        context.close()


def test_show_options_lists_module_options_in_the_same_table(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/request")
        shell.dispatch("set TEMPLATE User")
        shell.dispatch("show options")
        rows = {
            cells[1].strip(): [cell.strip() for cell in cells[2:4]]
            for line in output.getvalue().splitlines()
            if len(cells := line.split("│")) >= 5 and cells[1].strip()
        }
        assert rows["TEMPLATE"] == ["User", "yes"]
        assert rows["PROTOCOL"] == ["icpr", "no"]
        assert rows["FINDING_ID"] == ["-", "no"]
        assert "Module options: cert/request" in output.getvalue()
    finally:
        context.close()


def test_help_lists_commands_in_a_table(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("help")
        rendered = output.getvalue()
        assert "Command" in rendered and "Description" in rendered
        assert all(f"│ {name}" in rendered for name in ("connect", "show", "workspace"))
    finally:
        context.close()


def test_displayed_descriptions_are_plain_sentences(tmp_path: Path) -> None:
    from ce2t.shell.session_context import CONNECTION_OPTION_HELP

    shell, context, _ = _shell(tmp_path)
    try:
        modules = context.module_registry.all()
        texts = [module.description for module in modules]
        texts += [option.description for module in modules for option in module.options]
        texts += [description for _, description in CONNECTION_OPTION_HELP.values()]
        texts += [command.description for command in shell.registry.all()]
        assert all(text and ";" not in text for text in texts)
        # Option descriptions are full sentences; module and command ones are headlines.
        assert all(
            option.description.endswith(".") for module in modules for option in module.options
        )
    finally:
        context.close()


def test_connect_reports_values_derived_from_dc_host_name(tmp_path: Path, monkeypatch) -> None:
    from ce2t.application import dc_resolution
    from ce2t.transport.interfaces import RawDirectoryEntry

    monkeypatch.setattr(
        dc_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("192.0.2.10", 0))],
    )
    monkeypatch.setattr(
        dc_resolution,
        "read_root_dse",
        lambda settings: RawDirectoryEntry(
            "", {"defaultNamingContext": ["DC=lab,DC=example"]}, {}
        ),
    )
    session = PlaintextSession()
    output = StringIO()
    context = RuntimeContext(Settings(workspace_root=tmp_path), session_manager=session)
    renderer = ConsoleRenderer(Console(file=output, force_terminal=False, color_system=None))
    shell = InteractiveShell(context, renderer, secret_reader=lambda _: "temporary-secret")
    try:
        shell.dispatch("set DC_HOST_NAME dc02.lab.example")
        shell.dispatch("set USERNAME operator")
        shell.dispatch("set USE_LDAPS false")
        shell.dispatch("connect")
        rendered = output.getvalue()
        assert "DC_IP resolved from dc02.lab.example: 192.0.2.10" in rendered
        assert "DOMAIN from RootDSE of 192.0.2.10: lab.example" in rendered
        assert (session.settings.dc_ip, session.settings.domain) == ("192.0.2.10", "lab.example")
        assert context.connection_values["DOMAIN"] == ""
    finally:
        context.close()


def test_module_without_a_snapshot_keeps_the_active_findings(tmp_path: Path) -> None:
    from ce2t.application.contract import Artifact, ModuleResult
    from ce2t.modules.base import BaseModule
    from ce2t.modules.registry import ModuleRegistry
    from ce2t.transport.auth import CredentialMaterial

    class ConnectedSession(DisconnectedSession):
        connected = True
        directory = None
        settings = None
        identity = ("example.test", "operator@example.test")

        def credentials_copy(self) -> CredentialMaterial:
            return CredentialMaterial("operator@example.test", "secret")

    class CertModule(BaseModule):
        name = "cert/fake"
        description = "Produces an artifact, not an assessment"

        def run(self, context: object) -> ModuleResult:
            return ModuleResult(
                status="ok",
                messages=("Issued to CN=operator",),
                artifacts=(
                    Artifact(kind="PFX", path=str(tmp_path / "loot.pfx"), detail="expires 2027"),
                ),
            )

    output = StringIO()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path),
        session_manager=ConnectedSession(),
        module_registry=ModuleRegistry([CertModule()]),
    )
    renderer = ConsoleRenderer(
        Console(file=output, force_terminal=False, color_system=None, width=200)
    )
    shell = InteractiveShell(context, renderer, secret_reader=lambda _: "temporary-secret")
    sentinel: list[object] = [object()]
    try:
        context.connection_values.update(
            DOMAIN="example.test", USERNAME="operator@example.test", DC_IP="192.0.2.10"
        )
        shell.dispatch("use cert/fake")
        context.latest_findings = sentinel
        shell.dispatch("run")

        assert context.latest_findings is sentinel
        assert "Issued to CN=operator" in output.getvalue()
        assert f"PFX written to {tmp_path / 'loot.pfx'}" in output.getvalue()
        assert "Collected" not in output.getvalue()
    finally:
        context.close()


class RecordingSession(PlaintextSession):
    """Keeps the secret connect handed over, before the session clears it."""

    secret: str | None = None

    def connect(self, settings, credentials):
        self.secret = credentials.secret
        return super().connect(settings, credentials)


def _connect_shell(tmp_path: Path, secret: str):
    session = RecordingSession()
    output = StringIO()
    prompts: list[str] = []

    def reader(prompt: str) -> str:
        prompts.append(prompt)
        return secret

    context = RuntimeContext(Settings(workspace_root=tmp_path), session_manager=session)
    renderer = ConsoleRenderer(Console(file=output, force_terminal=False, color_system=None))
    shell = InteractiveShell(context, renderer, secret_reader=reader)
    for line in ("set DC_IP 192.0.2.10", "set DOMAIN example.test", "set USERNAME operator"):
        shell.dispatch(line)
    return shell, context, session, output, prompts


@pytest.mark.parametrize(
    ("lines", "message"),
    [
        (("unset DC_IP",), "Set DC_IP or DC_HOST_NAME"),
        (("set USE_LDAPS yes",), "USE_LDAPS must be true or false"),
        (
            ("set DC_HOST_NAME dc.example.test", "set CA_TLS_CERT /nonexistent/ca.pem"),
            "CA_TLS_CERT does not exist",
        ),
    ],
)
def test_connect_validates_settings_before_prompting_for_the_secret(
    tmp_path: Path, lines, message
) -> None:
    shell, context, session, output, prompts = _connect_shell(tmp_path, "temporary-secret")
    try:
        for line in lines:
            shell.dispatch(line)
        shell.dispatch("connect")
        assert message in output.getvalue()
        assert prompts == []
        assert not session.connected
    finally:
        context.close()


NT_HASH = "8846f7eaee8fb117ad06bdd830b7586c"
LM_HASH = "0123456789abcdef0123456789ABCDEF"
EMPTY_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        (NT_HASH, f"{EMPTY_LM_HASH}:{NT_HASH}"),
        (f":{NT_HASH}", f"{EMPTY_LM_HASH}:{NT_HASH}"),
        (f"{LM_HASH}:{NT_HASH}", f"{LM_HASH}:{NT_HASH}"),
        (f"  {NT_HASH}\n", f"{EMPTY_LM_HASH}:{NT_HASH}"),
    ],
)
def test_connect_hands_every_accepted_hash_form_over_as_lm_nt(
    tmp_path: Path, typed, expected
) -> None:
    shell, context, session, _, _ = _connect_shell(tmp_path, typed)
    try:
        shell.dispatch("set USE_LDAPS false")
        shell.dispatch("set AUTH_METHOD ntlm_hash")
        shell.dispatch("connect")
        assert session.secret == expected
    finally:
        context.close()


@pytest.mark.parametrize(
    "typed", ["z" * 32 + ":" + "z" * 32, NT_HASH[:-1], f"{NT_HASH}:", f"a:b:{NT_HASH}"]
)
def test_connect_rejects_a_malformed_hash_without_connecting(tmp_path: Path, typed) -> None:
    shell, context, session, output, _ = _connect_shell(tmp_path, typed)
    try:
        shell.dispatch("set USE_LDAPS false")
        shell.dispatch("set AUTH_METHOD ntlm_hash")
        shell.dispatch("connect")
        assert "32 hexadecimal characters" in output.getvalue()
        assert typed not in output.getvalue()
        assert not session.connected
    finally:
        context.close()
