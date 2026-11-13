from contextlib import contextmanager
from dataclasses import replace
from io import StringIO
from unittest.mock import Mock

import pytest
from rich.console import Console
from test_cert_modules import _pfx

from ce2t.application.cert.auth import CertAuthService
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError
from ce2t.models.certificate import PkinitResult
from ce2t.modules.cert.auth import CertAuthModule
from ce2t.modules.registry import ModuleRegistry
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext
from ce2t.transport.cert_auth import SchannelSession
from ce2t.transport.interfaces import RawDirectoryEntry


class UnusableSession:
    """Even a stale shared session must never be consulted for certificate authentication."""

    def __init__(self, connected):
        self.connected = connected

    @property
    def identity(self):
        pytest.fail("certificate authentication consulted the initial identity")

    @property
    def directory(self):
        pytest.fail("certificate authentication used the shared directory")

    @property
    def settings(self):
        pytest.fail("certificate authentication used stale session settings")

    def credentials_copy(self):
        pytest.fail("certificate authentication requested password/hash credentials")

    def disconnect(self):
        pass


@pytest.mark.parametrize("method", ["schannel", "pkinit"])
@pytest.mark.parametrize("connected", [False, True])
def test_certificate_authentication_runs_without_an_initial_identity(tmp_path, method, connected):
    pfx = _pfx(tmp_path)
    calls = []

    class Schannel:
        @contextmanager
        def session(self, settings, certificate, key):
            calls.append(settings)
            assert settings.use_ldaps
            yield SchannelSession(True, "u:EXAMPLE\\administrator", "DC=example,DC=test", object())

    class Pkinit:
        def authenticate(self, settings, certificate, key, username, **kwargs):
            calls.append(settings)
            assert username == "administrator"
            assert kwargs["address"] == "192.0.2.20"
            return PkinitResult(True, identity="administrator@EXAMPLE.TEST", ccache=b"ticket")

    module = CertAuthModule(CertAuthService(Schannel(), Pkinit(), shell_reader=lambda _: "exit"))
    context = RuntimeContext(
        Settings(workspace_root=tmp_path / "ws"),
        session_manager=UnusableSession(connected),
        module_registry=ModuleRegistry([module]),
    )
    output = StringIO()
    shell = InteractiveShell(
        context,
        ConsoleRenderer(Console(file=output, width=200)),
        secret_reader=lambda _: pytest.fail("must not prompt for an initial secret"),
        confirm_reader=lambda _: pytest.fail("must not prompt to change workspace domain"),
    )
    try:
        context.connection_values.update(
            DC_IP="192.0.2.20", DC_HOST_NAME="dc.example.test", DOMAIN="example.test",
            USE_LDAPS="false", USERNAME="stale-user" if connected else "",
        )
        sentinel = [object()]
        context.latest_findings = sentinel
        shell.dispatch("use cert/auth")
        context.set_option("PFX", str(pfx))
        context.set_option("METHOD", method)
        context.set_option("OUTPUT", str(tmp_path / "ticket.ccache"))
        shell.dispatch("run")
        assert len(calls) == 1
        assert calls[0].dc_ip == "192.0.2.20"
        assert "Error:" not in output.getvalue()
        assert "administrator" in output.getvalue()
        assert context.latest_findings is sentinel
        assert context.session_manager.connected == connected
        if method == "pkinit":
            assert (tmp_path / "ticket.ccache").read_bytes() == b"ticket"
    finally:
        context.close()


def test_standalone_pkinit_with_ip_and_realm_does_not_require_ldap(tmp_path, monkeypatch):
    from test_cert_modules import _context, _pkinit_service, _pkinit_values

    reader = Mock(side_effect=AssertionError("PKINIT must not require LDAP discovery"))
    monkeypatch.setattr("ce2t.application.dc_resolution.read_root_dse", reader)
    service, fake = _pkinit_service(PkinitResult(True, ccache=b"ticket"))
    context = _context(tmp_path, _pkinit_values(tmp_path, OUTPUT=str(tmp_path / "ticket")))
    context = replace(
        context, username="", credentials=None,
        connection=replace(context.connection, dc_host_name=""),
    )
    try:
        assert service.run(context).status == "ok"
        assert fake.calls[0]["username"] == "administrator"
        reader.assert_not_called()
    finally:
        context.workspace.close()


def test_standalone_schannel_resolves_missing_dc_metadata_without_credentials(
    tmp_path, monkeypatch,
):
    from test_cert_modules import FakeSchannel, _context

    reader = Mock(return_value=RawDirectoryEntry(
        "", {"dnsHostName": ["dc.example.test"], "defaultNamingContext": ["DC=example,DC=test"]}, {}
    ))
    monkeypatch.setattr("ce2t.application.dc_resolution.read_root_dse", reader)
    context = _context(tmp_path, {"PFX": str(_pfx(tmp_path))})
    context = replace(
        context, username="", credentials=None,
        connection=replace(context.connection, dc_host_name="", domain="", verify_tls=False),
    )
    try:
        service = CertAuthService(FakeSchannel(connection=object()), shell_reader=lambda _: "exit")
        assert service.run(context).status == "ok"
        reader.assert_called_once()
    finally:
        context.workspace.close()


def test_schannel_shell_reads_its_lines_through_an_editing_prompt(tmp_path, monkeypatch):
    from test_cert_modules import FakeSchannel, _context

    prompts = []

    class Session:
        def prompt(self, message):
            prompts.append(message)
            return "exit"

    monkeypatch.setattr("ce2t.application.cert.auth.PromptSession", Session)
    context = _context(tmp_path, {"PFX": str(_pfx(tmp_path))})
    try:
        assert CertAuthService(FakeSchannel(connection=object())).run(context).status == "ok"
        assert prompts == ["ldap> "]
    finally:
        context.workspace.close()


def test_cert_auth_options_do_not_require_a_username(tmp_path):
    from test_shell import _shell

    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/auth")
        shell.dispatch("show options")
        rows = {
            line.split("│")[1].strip(): line.split("│")[3].strip()
            for line in output.getvalue().splitlines()
            if line.count("│") >= 4 and line.split("│")[1].strip()
        }
        assert rows["USERNAME"] == "no"
        assert "This module runs without connect and without USERNAME" in output.getvalue()
    finally:
        context.close()


def test_cert_auth_missing_options_do_not_fall_back_to_connect(tmp_path):
    from test_shell import _shell

    shell, context, output = _shell(tmp_path)
    try:
        shell.dispatch("use cert/auth")
        shell.dispatch("run")
        assert "Missing required options: PFX" in output.getvalue()
        context.set_option("PFX", str(_pfx(tmp_path)))
        shell.dispatch("run")
        assert "Set DC_IP or DC_HOST_NAME" in output.getvalue()
        assert "run connect first" not in output.getvalue()
    finally:
        context.close()


def test_standalone_schannel_with_tls_verification_requires_dc_host_name(tmp_path, monkeypatch):
    from test_cert_modules import FakeSchannel, _context

    reader = Mock(side_effect=AssertionError("the DC must not be asked for its own name"))
    monkeypatch.setattr("ce2t.application.dc_resolution.read_root_dse", reader)
    context = _context(tmp_path, {"PFX": str(_pfx(tmp_path))})
    context = replace(
        context, username="", credentials=None,
        connection=replace(context.connection, dc_host_name=""),
    )
    try:
        service = CertAuthService(FakeSchannel(connection=object()), shell_reader=lambda _: "exit")
        with pytest.raises(ConfigurationError, match="Set DC_HOST_NAME"):
            service.run(context)
    finally:
        context.workspace.close()
