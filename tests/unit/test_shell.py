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
    def connect(self, settings, credentials, ccache=None):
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
        assert "[E] " in output.getvalue()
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
    "module",
    ["scan/all", "cert/request", "cert/retrieve", "cert/resubmit", "exploit/esc7", "user/modify"],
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
        assert rows["USERNAME"] == "unless kerberos"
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

    def connect(self, settings, credentials, ccache=None):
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


def _exported(output: StringIO) -> str:
    """The pasteable line of an export, which the renderer leaves unwrapped."""
    lines = [line for line in output.getvalue().splitlines() if line.startswith("set ")]
    assert len(lines) == 1
    return lines[0]


def _export(shell, output: StringIO) -> str:
    output.truncate(0)
    output.seek(0)
    assert shell.dispatch("export options")
    return _exported(output)


def test_export_options_round_trips_the_connection_options(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        assert shell.dispatch(
            "set DC_HOST_NAME=dc01.lab.local USERNAME='lab\\operator' USE_LDAPS=false"
        )
        settled = dict(context.connection_values)
        line = _export(shell, output)

        shell.dispatch("unset DC_HOST_NAME")
        shell.dispatch("unset USE_LDAPS")
        shell.dispatch("set CA_IP=192.0.2.123")
        assert context.connection_values != settled

        assert shell.dispatch(line)
        assert context.connection_values == settled
    finally:
        context.close()


def test_export_options_covers_the_active_module_alone(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("set USE_LDAPS=false")
        shell.dispatch("use cert/auth")
        shell.dispatch("set METHOD=pkinit")

        assert _export(shell, output) == "set METHOD=pkinit RECOVER_NT_HASH=false"

        shell.dispatch("back")
        connection = _export(shell, output)
        assert "pkinit" not in connection
        assert "USE_LDAPS=false" in connection
    finally:
        context.close()


@pytest.mark.parametrize(
    ("module", "option"),
    [("cert/auth", "PFX_PASSWORD"), ("cert/request", "AGENT_PFX_PASSWORD")],
)
def test_export_options_names_a_secret_without_exporting_it(tmp_path: Path, module, option):
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch(f"use {module}")
        assert shell.dispatch(f"set {option}")
        line = _export(shell, output)

        assert "temporary-secret" not in output.getvalue()
        assert option not in line
        assert "not exported" in output.getvalue() and option in output.getvalue()
    finally:
        context.close()


def test_export_options_keeps_finding_id_and_drops_what_it_derived(tmp_path: Path) -> None:
    from ce2t.shell.session_context import FINDING_SOURCE, OPERATOR_SOURCE

    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/request")
        shell.dispatch("set SUBJECT=operator")
        context.module_values["FINDING_ID"] = "esc1-0001"
        context.module_value_sources["FINDING_ID"] = OPERATOR_SOURCE
        context.module_values["CA"] = "DERIVED-CA"
        context.module_value_sources["CA"] = FINDING_SOURCE

        line = _export(shell, output)

        assert "FINDING_ID=esc1-0001" in line
        assert "SUBJECT=operator" in line
        assert "DERIVED-CA" not in line
    finally:
        context.close()


@pytest.mark.parametrize("override", ["", "   "])
def test_export_preserves_an_empty_override_of_a_finding_preset(tmp_path: Path, override: str):
    import shlex
    from dataclasses import replace

    from conftest import snapshot_factory

    from ce2t.analysis.checks.esc15 import ESC15Check

    shell, context, output = _shell(tmp_path)
    try:
        snapshot = snapshot_factory()
        template = replace(snapshot.certificate_templates[0], schema_version=1)
        snapshot = replace(snapshot, certificate_templates=(template,))
        context.workspace.save_assessment(snapshot, ESC15Check().evaluate(snapshot), "scan/all")
        finding_id = context.workspace.active_findings()[0].id
        shell.dispatch("use cert/request")
        shell.dispatch(f"set FINDING_ID={finding_id}")
        assert context.module_values["APPLICATION_POLICIES"] == "Client Authentication"
        shell.dispatch(f"set APPLICATION_POLICIES={shlex.quote(override)}")
        expected_values = dict(context.module_values)
        line = _export(shell, output)

        shell.dispatch("use cert/request")
        shell.dispatch(line)

        assert "[E]" not in output.getvalue()
        assert context.module_values["APPLICATION_POLICIES"] == override
        assert context.module_value_sources["APPLICATION_POLICIES"] == "operator"
        for name, value in expected_values.items():
            assert context.module_values[name] == value
    finally:
        context.close()


def test_multi_set_applies_nothing_when_one_pair_is_refused(tmp_path: Path) -> None:
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/auth")
        before = (dict(context.connection_values), dict(context.module_values))

        assert shell.dispatch("set METHOD=pkinit USE_LDAPS=false BOGUS=1")

        assert "BOGUS" in output.getvalue()
        assert "pkinit" not in output.getvalue()
        assert (dict(context.connection_values), dict(context.module_values)) == before
    finally:
        context.close()


@pytest.mark.parametrize("option", ["PFX_PASSWORD", "PASSWORD"])
def test_a_pair_never_carries_a_secret_into_the_shell_or_its_history(tmp_path: Path, option: str):
    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/auth")
        line = f"set METHOD=pkinit {option}=do-not-retain"
        shell.session.history.append_string(line)

        assert shell.dispatch(line)

        assert "do-not-retain" not in output.getvalue()
        assert "do-not-retain" not in str(shell.session.history.get_strings())
        assert "do-not-retain" not in str(context.module_values)
        assert "do-not-retain" not in str(context.connection_values)
        assert "METHOD" not in context.module_values
    finally:
        context.close()


def test_the_single_option_form_still_takes_a_value_holding_an_equals_sign(tmp_path: Path):
    shell, context, _ = _shell(tmp_path)
    try:
        shell.dispatch("use cert/request")

        assert shell.dispatch("set SUBJECT CN=operator,OU=lab")
        assert context.module_values["SUBJECT"] == "CN=operator,OU=lab"
        assert shell.dispatch("set DOMAIN lab.local")
        assert context.connection_values["DOMAIN"] == "lab.local"
    finally:
        context.close()


def test_an_unexpected_error_in_a_command_does_not_end_the_shell(tmp_path: Path, monkeypatch):
    shell, context, output = _shell(tmp_path)
    try:
        def fail(_args):
            raise ValueError("do-not-show: unredacted text")

        monkeypatch.setattr(shell.registry.get("show"), "execute", fail)
        assert shell.dispatch("show options") is True
        assert "Unexpected error (ValueError)" in output.getvalue()
        assert "do-not-show" not in output.getvalue()
    finally:
        context.close()


def test_end_of_input_at_a_commands_prompt_still_leaves_the_shell(tmp_path: Path, monkeypatch):
    shell, context, _ = _shell(tmp_path)
    try:
        def end(_args):
            raise EOFError

        monkeypatch.setattr(shell.registry.get("show"), "execute", end)
        with pytest.raises(EOFError):
            shell.dispatch("show options")
    finally:
        context.close()


def _listing(output: StringIO, before: int) -> list[str]:
    return [line.strip() for line in output.getvalue()[before:].splitlines() if line.strip()]


def test_show_workspaces_marks_the_open_one(tmp_path: Path):
    shell, context, output = _shell(tmp_path)
    try:
        assert shell.dispatch("workspace new lab")
        before = len(output.getvalue())
        assert shell.dispatch("show workspaces")
        assert _listing(output, before) == ["default", "lab (current)"]

        assert shell.dispatch("workspace load default")
        before = len(output.getvalue())
        assert shell.dispatch("show workspaces")
        assert _listing(output, before) == ["default (current)", "lab"]
    finally:
        context.close()


def test_show_workspaces_marks_a_workspace_opened_under_another_case(tmp_path: Path):
    shell, context, output = _shell(tmp_path)
    try:
        assert shell.dispatch("workspace new lab")
        if not (tmp_path / "LAB").exists():
            pytest.skip("filesystem is case-sensitive: LAB would be another workspace")
        assert shell.dispatch("workspace load LAB")
        before = len(output.getvalue())
        assert shell.dispatch("show workspaces")
        assert _listing(output, before) == ["default", "lab (current)"]
    finally:
        context.close()


@pytest.mark.parametrize("show_banner", [True, False])
def test_startup_banner_follows_the_setting(
    tmp_path: Path, show_banner: bool, monkeypatch: pytest.MonkeyPatch
):
    from ce2t.shell import interactive_shell
    from ce2t.shell.interactive_shell import banner

    # Not the real version, so what is shown can only have come from __version__.
    monkeypatch.setattr(interactive_shell, "__version__", "9.9")
    output = StringIO()
    context = RuntimeContext(
        Settings(workspace_root=tmp_path, show_banner=show_banner),
        session_manager=DisconnectedSession(),
    )
    shell = InteractiveShell(
        context, ConsoleRenderer(Console(file=output, force_terminal=False, color_system=None))
    )

    def end_session(_prompt: str) -> str:
        raise EOFError

    shell.session.prompt = end_session  # type: ignore[method-assign]
    shell.run()

    text = output.getvalue()
    art = banner("9.9").splitlines()
    assert (art[1] in text) is show_banner
    assert ("|_| v9.9" in text) is show_banner
    assert ("by @ortr8s" in text) is show_banner
    # The art names the tool and version, so the title line repeats neither.
    assert ("CE2T 9.9 — AD [C]S Enumeration and Exploitation Tool" in text) is not show_banner
    assert "AD [C]S Enumeration and Exploitation Tool" in text
    if show_banner:
        assert text.index(art[-1]) < text.index("AD [C]S Enumeration")


def test_banner_credit_stays_aligned_with_the_version():
    from ce2t.shell.interactive_shell import banner

    for version in ("1.0", "12.3.4"):
        *_, bottom, credit = banner(version).splitlines()
        assert bottom.endswith(f"|_| v{version}")
        assert len(credit) == len(bottom) and credit.endswith("by @ortr8s")


def test_package_metadata_takes_its_version_from_the_code():
    import tomllib

    import ce2t

    project = tomllib.loads(
        (Path(__file__).resolve().parents[2] / "pyproject.toml").read_text()
    )
    # One version, written in ce2t.__version__: pip, wheels and the shell all read it.
    assert "version" not in project["project"]
    assert "version" in project["project"]["dynamic"]
    assert project["tool"]["setuptools"]["dynamic"]["version"] == {"attr": "ce2t.__version__"}
    assert ce2t.__version__
