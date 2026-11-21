from __future__ import annotations

import base64
import os
import stat
import tempfile
from io import StringIO
from pathlib import Path
from unittest.mock import Mock

import pytest
from impacket.krb5 import constants
from impacket.krb5.ccache import CCache, Header
from impacket.krb5.ccache import Principal as CCachePrincipal
from impacket.krb5.types import Principal as KerberosPrincipal
from rich.console import Console

from ce2t.application.session_manager import SessionManager
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.commands import ConnectCommand
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext
from ce2t.transport import ccache
from ce2t.transport.auth import AuthMethod, ConnectionSettings, CredentialMaterial
from ce2t.transport.ldap import _auth_arguments
from ce2t.transport.rpc_worker import smb_rpc, split_secret, use_kerberos


def _write_ccache(path: Path, principal: str = "alice", realm: str = "LAB.LOCAL") -> None:
    cache = CCache()
    header = Header()
    header["tag"], header["taglen"], header["tagdata"] = 1, 8, b"\x00" * 8
    cache.headers = [header]
    owner = KerberosPrincipal(principal, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    owner.realm = realm
    stored = CCachePrincipal()
    stored.fromPrincipal(owner)
    cache.principal = stored
    cache.credentials = []
    cache.saveFile(str(path))


def test_from_path_reads_the_client_principal(tmp_path: Path) -> None:
    cache_file = tmp_path / "ticket.ccache"
    _write_ccache(cache_file, "operator", "EXAMPLE.TEST")
    resolved = ccache.from_path(cache_file)
    assert (resolved.username, resolved.domain) == ("operator", "EXAMPLE.TEST")
    assert resolved.temporary is False
    resolved.cleanup()
    assert cache_file.exists()  # a user's own file is never deleted


def test_from_path_rejects_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="does not exist"):
        ccache.from_path(tmp_path / "absent.ccache")


def test_from_path_keeps_the_full_principal_and_resolves_relative_paths(tmp_path, monkeypatch):
    _write_ccache(tmp_path / "ticket.ccache", "service/host")
    monkeypatch.chdir(tmp_path)
    resolved = ccache.from_path(Path("ticket.ccache"))
    assert resolved.path == tmp_path / "ticket.ccache"
    assert resolved.username == "service/host"


def test_empty_client_name_is_rejected(tmp_path):
    path = tmp_path / "ticket.ccache"
    _write_ccache(path)
    cache = CCache.loadFile(str(path))
    cache.principal.components = []
    cache.principal.header["num_components"] = 0
    cache.saveFile(str(path))
    with pytest.raises(ConfigurationError, match="no client name"):
        ccache.from_path(path)


def test_interrupted_cache_validation_removes_the_temporary_file(tmp_path, monkeypatch):
    monkeypatch.setattr(ccache.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(ccache, "_read_principal", Mock(side_effect=KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        ccache.from_base64(base64.b64encode(b"cache data").decode())
    assert not list(tmp_path.iterdir())


def test_from_base64_writes_a_private_temporary_file(tmp_path: Path) -> None:
    source = tmp_path / "ticket.ccache"
    _write_ccache(source, "alice", "LAB.LOCAL")
    blob = base64.b64encode(source.read_bytes()).decode()

    resolved = ccache.from_base64(blob)
    try:
        assert (resolved.username, resolved.domain) == ("alice", "LAB.LOCAL")
        assert resolved.temporary is True
        assert stat.S_IMODE(resolved.path.stat().st_mode) == 0o600
    finally:
        resolved.cleanup()
    assert not resolved.path.exists()


def test_from_base64_rejects_non_base64() -> None:
    with pytest.raises(ConfigurationError, match="not a path, a loot number"):
        ccache.from_base64("this is not base64 !!!")


def test_from_base64_rejects_a_valid_base64_that_is_not_a_ccache() -> None:
    with pytest.raises(ConfigurationError, match="could not be parsed"):
        ccache.from_base64(base64.b64encode(b"garbage bytes").decode())


def test_from_base64_leaves_no_file_when_the_cache_is_invalid() -> None:
    before = set(Path(tempfile.gettempdir()).glob("ce2t-*.ccache"))
    with pytest.raises(ConfigurationError):
        ccache.from_base64(base64.b64encode(b"garbage bytes").decode())
    after = set(Path(tempfile.gettempdir()).glob("ce2t-*.ccache"))
    assert after == before


def test_split_secret_empties_credentials_for_kerberos() -> None:
    payload = {"secret": "op.ccache", "method": "kerberos"}
    assert split_secret(payload) == ("", "", "")


def test_use_kerberos_points_krb5ccname_at_the_cache(monkeypatch) -> None:
    monkeypatch.delenv("KRB5CCNAME", raising=False)
    assert use_kerberos({"secret": "op.ccache", "method": "password"}) is False
    assert "KRB5CCNAME" not in os.environ
    assert use_kerberos({"secret": "op.ccache", "method": "kerberos"}) is True
    assert os.environ["KRB5CCNAME"] == "op.ccache"


def _settings() -> ConnectionSettings:
    return ConnectionSettings(dc_ip="192.0.2.10", dc_host_name="dc.lab.local", domain="lab.local")


def test_auth_arguments_binds_kerberos_over_sasl(monkeypatch) -> None:
    pytest.importorskip("gssapi")
    from ldap3 import KERBEROS, SASL

    monkeypatch.setenv("KRB5CCNAME", "original.ccache")
    credentials = CredentialMaterial(
        username="alice", secret="op.ccache", method=AuthMethod.KERBEROS
    )
    arguments = _auth_arguments(_settings(), credentials)
    assert arguments == {
        "authentication": SASL,
        "sasl_mechanism": KERBEROS,
        "sasl_credentials": ("dc.lab.local",),
        "user": "alice@LAB.LOCAL",
        "cred_store": {"ccache": "op.ccache"},
    }
    assert os.environ["KRB5CCNAME"] == "original.ccache"


def test_auth_arguments_keeps_simple_and_ntlm_unchanged() -> None:
    password = CredentialMaterial("alice", "pw", method=AuthMethod.PASSWORD)
    assert _auth_arguments(_settings(), password) == {
        "authentication": "SIMPLE",
        "user": "alice@lab.local",
        "password": "pw",
    }
    ntlm = CredentialMaterial("alice", "lm:nt", method=AuthMethod.NTLM_HASH)
    arguments = _auth_arguments(_settings(), ntlm)
    assert arguments["user"] == "LAB\\alice"
    assert arguments["authentication"] == "NTLM"


def test_smb_and_rpc_both_use_kerberos(monkeypatch) -> None:
    from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_GSS_NEGOTIATE

    monkeypatch.delenv("KRB5CCNAME", raising=False)
    transport = Mock()
    factory = Mock(return_value=transport)
    monkeypatch.setattr("ce2t.transport.rpc_worker.transport.SMBTransport", factory)
    _, dce = smb_rpc({
        "address": "192.0.2.20", "remote_name": "ca.lab.local", "domain": "lab.local",
        "username": "alice", "secret": "ticket.ccache", "method": "kerberos",
        "kdc_host": "192.0.2.10",
    }, r"\cert")
    assert factory.call_args.kwargs["password"] == ""
    assert factory.call_args.kwargs["remoteName"] == "ca.lab.local"
    transport.set_kerberos.assert_called_once_with(True, kdcHost="192.0.2.10")
    dce.set_auth_type.assert_called_once_with(RPC_C_AUTHN_GSS_NEGOTIATE)


@pytest.mark.parametrize(("module_name", "operation"), [
    ("ca.csra_worker", "collect"),
    ("ca.security_worker", "security_operation"),
    ("enrollment.admin_worker", "resubmit"),
    ("enrollment.wcce_worker", "request_certificate"),
    ("enrollment.wcce_worker", "retrieve_certificate"),
])
def test_dcom_uses_kerberos_and_preserves_the_service_hostname(
    monkeypatch, module_name, operation
) -> None:
    from importlib import import_module

    module = import_module(f"ce2t.transport.{module_name}")
    monkeypatch.delenv("KRB5CCNAME", raising=False)
    factory = Mock(side_effect=RuntimeError("stop before network access"))
    monkeypatch.setattr(module, "DCOMConnection", factory)
    getattr(module, operation)({
        "address": "192.0.2.20", "remote_name": "ca.lab.local", "domain": "lab.local",
        "username": "alice", "secret": "ticket.ccache", "method": "kerberos",
        "kdc_host": "192.0.2.10", "request_id": 7, "operation": "read",
    })
    assert factory.call_count == 1
    args, kwargs = factory.call_args
    assert args == ("ca.lab.local",)
    assert kwargs["remoteHost"] == "192.0.2.20"
    assert kwargs["doKerberos"] is True
    assert kwargs["kdcHost"] == "192.0.2.10"
    assert kwargs["password"] == ""
    assert os.environ["KRB5CCNAME"] == "ticket.ccache"


def test_gssapi_failure_is_redacted_and_closes_ldap(monkeypatch) -> None:
    MissingCredentialsError = pytest.importorskip("gssapi.exceptions").MissingCredentialsError

    from ce2t.transport.ldap import open_connection

    connection = Mock()
    connection.bind.side_effect = MissingCredentialsError(0, 0, "sensitive details")
    monkeypatch.setattr("ce2t.transport.ldap._KerberosConnection", Mock(return_value=connection))
    with pytest.raises(TransportError, match="MissingCredentialsError") as failure:
        open_connection(
            _settings(), CredentialMaterial("alice", "ticket.ccache", AuthMethod.KERBEROS),
            read_only=True,
        )
    assert "sensitive details" not in str(failure.value)
    connection.unbind.assert_called_once()


@pytest.mark.parametrize(("minor", "expected"), [
    (2529639066, "realm is not configured"),
    (-1765328230, "realm is not configured"),
    (2529639068, "Cannot reach the KDC"),
    (2529638944, "ticket has expired"),
    (1234, "GSSError"),
])
def test_gssapi_errors_report_safe_codes_and_actionable_reasons(minor, expected):
    from ce2t.transport.ldap import _failure_reason

    GSSError = pytest.importorskip("gssapi.exceptions").GSSError
    error = GSSError(851968, minor & 0xFFFFFFFF, b"secret-ticket-data")
    # A signed code may also be supplied by another GSSAPI implementation.
    error.min_code = minor
    reason = _failure_reason(error)
    assert expected in reason
    assert "major 0x000d0000" in reason
    assert f"minor 0x{minor & 0xFFFFFFFF:08x}" in reason
    assert "secret-ticket-data" not in reason


@pytest.fixture
def kerberos_bind(monkeypatch):
    from types import SimpleNamespace

    from ldap3 import KERBEROS, NONE, SASL, Server

    from ce2t.transport.ldap import _KerberosConnection

    gssapi = pytest.importorskip("gssapi")
    credentials = Mock()
    monkeypatch.setattr(gssapi, "Credentials", credentials)
    context = Mock(complete=False)

    def step(token):
        if token is None:
            return b"AP-REQ"
        assert token == b"AP-REP"
        context.complete = True
        return None

    context.step.side_effect = step
    context.unwrap.return_value = SimpleNamespace(message=b"\x01\x00\x00\x00")
    context.wrap.return_value = SimpleNamespace(message=b"signed-layer-selection")
    factory = Mock(return_value=context)
    monkeypatch.setattr(gssapi, "SecurityContext", factory)
    channel_bindings = object()
    monkeypatch.setattr(
        "ldap3.protocol.sasl.kerberos.get_channel_bindings", lambda _: channel_bindings
    )
    connection = _KerberosConnection(
        Server("192.0.2.10", get_info=NONE), authentication=SASL, sasl_mechanism=KERBEROS,
        user="alice@LAB.LOCAL", sasl_credentials=("dc.lab.local",),
        cred_store={"ccache": "selected.ccache"}, raise_exceptions=True,
    )
    connection.closed = False
    connection.send = Mock()
    replies = iter([
        {"result": 14, "saslCreds": b"AP-REP"},
        {"result": 14, "saslCreds": b"signed-server-layers"},
        {"result": 0},
    ])

    def receive(_):
        connection.result = next(replies)
        return [connection.result]

    connection.post_send_single_response = receive
    return connection, context, credentials, factory, channel_bindings


def test_kerberos_bind_accepts_the_binary_no_layer_offer(kerberos_bind):
    connection, context, credentials, factory, channel_bindings = kerberos_bind
    assert connection.bind()
    assert connection.bound
    assert not connection.sasl_in_progress
    assert credentials.call_args.kwargs["store"] == {"ccache": "selected.ccache"}
    assert str(factory.call_args.kwargs["name"]) == "ldap@dc.lab.local"
    assert factory.call_args.kwargs["channel_bindings"] is channel_bindings
    context.unwrap.assert_called_once_with(b"signed-server-layers")
    context.wrap.assert_called_once_with(b"\x01\x00\x00\x00", encrypt=False)
    requests = [call.args[1]["authentication"]["sasl"] for call in connection.send.call_args_list]
    assert [str(request["mechanism"]) for request in requests] == ["GSSAPI"] * 3
    assert [bytes(request["credentials"]) for request in requests] == [
        b"AP-REQ", b"", b"signed-layer-selection",
    ]


@pytest.mark.parametrize("offer", [b"", b"\x01\x00\x00\x01", b"\x02\x00\x10\x00"])
def test_kerberos_bind_rejects_invalid_or_required_security_layers(kerberos_bind, offer):
    connection, context, *_ = kerberos_bind
    context.unwrap.return_value.message = offer
    with pytest.raises(TransportError):
        connection.bind()
    assert not connection.bound
    assert not connection.sasl_in_progress
    assert connection.send.call_count == 2  # no layer selection or error-masking abort


def test_kerberos_bind_preserves_gssapi_failure_without_sending_abort(kerberos_bind):
    from gssapi.exceptions import MissingCredentialsError

    connection, context, *_ = kerberos_bind
    failure = MissingCredentialsError(0, 0, "sensitive details")
    context.step.side_effect = failure
    with pytest.raises(MissingCredentialsError) as caught:
        connection.bind()
    assert caught.value is failure
    assert not connection.sasl_in_progress
    connection.send.assert_not_called()


@pytest.mark.parametrize(("username", "domain"), [
    ("bob", "lab.local"), ("alice@other.local", "lab.local"), ("alice", "other.local"),
])
def test_mismatched_cache_identity_is_rejected_and_cleaned(tmp_path, monkeypatch, username, domain):
    from dataclasses import replace

    source = tmp_path / "ticket.ccache"
    _write_ccache(source)
    resolved = ccache.from_path(source)
    resolved.temporary = True
    command = ConnectCommand(Mock(), Mock(), secret_reader=lambda _: "ticket")
    monkeypatch.setattr(command, "_resolve_ccache", lambda _: resolved)
    with pytest.raises(ConfigurationError, match="must match"):
        command._read_credential(replace(_settings(), domain=domain), username, AuthMethod.KERBEROS)
    assert not source.exists()


@pytest.mark.parametrize("error", [TransportError("bind failed"), KeyboardInterrupt()])
def test_failed_connect_cleans_temporary_cache_and_credentials(tmp_path, monkeypatch, error):
    source = tmp_path / "ticket.ccache"
    _write_ccache(source)
    resolved = ccache.from_path(source)
    resolved.temporary = True
    directory = Mock()
    directory.connect.side_effect = error
    monkeypatch.setattr(
        "ce2t.application.session_manager.Ldap3DirectoryTransport", Mock(return_value=directory)
    )
    credentials = CredentialMaterial("alice", str(source), AuthMethod.KERBEROS)
    manager = SessionManager()
    with pytest.raises(type(error)):
        manager.connect(_settings(), credentials, resolved)
    assert not source.exists()
    assert credentials.secret == ""
    assert not manager.connected


class _FakeDirectory:
    """Stands in for the ldap transport so a Kerberos connect can succeed without a DC."""

    connected = False

    def __init__(self, settings, credentials) -> None:
        self.security_summary = "LDAPS (Kerberos)"
        self.credentials = credentials

    def connect(self) -> None:
        self.connected = True

    def close(self) -> None:
        self.connected = False


@pytest.mark.parametrize("username", ["", "alice", "ALICE@LAB.LOCAL"])
def test_connect_with_a_base64_kerberos_ticket_and_cleanup(
    tmp_path: Path, monkeypatch, username: str
) -> None:
    monkeypatch.setattr(
        "ce2t.application.session_manager.Ldap3DirectoryTransport", _FakeDirectory
    )
    source = tmp_path / "source.ccache"
    _write_ccache(source)
    blob = base64.b64encode(source.read_bytes()).decode()
    blob = blob[:40] + " \n" * 300 + blob[40:]
    output = StringIO()
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    renderer = ConsoleRenderer(Console(file=output, force_terminal=False, color_system=None))
    shell = InteractiveShell(context, renderer, secret_reader=lambda _: blob)
    context.connection_values["USERNAME"] = username
    try:
        for line in (
            "set DC_IP 192.0.2.10",
            "set DC_HOST_NAME dc.lab.local",
            "set DOMAIN lab.local",
            "set CA_HOST_NAME ca.lab.local",
            "set AUTH_METHOD kerberos",
            "connect",
        ):
            shell.dispatch(line)
        assert context.session_manager.connected
        credentials = context.session_manager.credentials_copy()
        assert credentials.method.value == "kerberos"
        assert credentials.username == "alice"  # taken from the ticket, USERNAME was unset
        assert credentials.kdc_host == "192.0.2.10"
        ticket_file = Path(credentials.secret)
        assert ticket_file.exists()
    finally:
        context.close()
    assert not ticket_file.exists()  # the temporary ccache is removed on disconnect
