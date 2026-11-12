from __future__ import annotations

import socket
import stat
import struct
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest
from ldap3 import Connection, Tls
from ldap3.core.exceptions import LDAPSocketOpenError, LDAPSocketReceiveError

from ce2t.transport.auth import ConnectionSettings
from ce2t.transport.cert_auth import SchannelAuthenticator

SETTINGS = ConnectionSettings(
    dc_ip="192.0.2.10", dc_host_name="dc.example.test", domain="example.test"
)


@pytest.fixture
def transport(monkeypatch, tmp_path):
    directory = tmp_path / "schannel"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr("ce2t.transport.cert_auth.tempfile.mkdtemp", lambda **_: str(directory))
    tls = Mock()
    server = Mock()
    conn = Mock()
    conn.extend.standard.who_am_i.return_value = "u:EXAMPLE\\operator"
    conn.search.return_value = True
    conn.response = [{"raw_attributes": {"defaultNamingContext": [b"DC=example,DC=test"]}}]
    monkeypatch.setattr("ce2t.transport.cert_auth.Tls", tls)
    monkeypatch.setattr("ce2t.transport.cert_auth.Server", server)
    monkeypatch.setattr("ce2t.transport.cert_auth.Connection", Mock(return_value=conn))
    return conn, directory, tls, server


def test_ldaps_uses_tls_identity_without_an_external_or_anonymous_bind(transport):
    conn, directory, tls, server = transport
    with SchannelAuthenticator().session(SETTINGS, b"certificate", b"private key") as session:
        assert session.authenticated
        assert session.identity == "u:EXAMPLE\\operator"
        assert session.base_dn == "DC=example,DC=test"
        assert session.connection is conn
        conn.open.assert_called_once()
        conn.bind.assert_not_called()
        conn.unbind.assert_not_called()
        assert server.call_args.kwargs["port"] == 636
        assert server.call_args.kwargs["use_ssl"] is True
        assert tls.call_args.kwargs["valid_names"] == [SETTINGS.dc_host_name]
        key = Path(tls.call_args.kwargs["local_private_key_file"])
        assert key.read_bytes() == b"private key"
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
    conn.unbind.assert_called_once()
    assert not directory.exists()


@pytest.mark.parametrize("identity", [None, "", "   ", False, {"result": 50}])
def test_unconfirmed_identity_never_opens_a_shell_and_closes_connection(transport, identity):
    conn, directory, _, _ = transport
    conn.extend.standard.who_am_i.return_value = identity
    with SchannelAuthenticator().session(SETTINGS, b"certificate", b"key") as session:
        assert not session.authenticated
        assert session.connection is None
        assert "did not confirm" in session.errors[0]
        conn.unbind.assert_called_once()
    conn.search.assert_not_called()
    assert not directory.exists()


def test_missing_naming_context_closes_connection(transport):
    conn, directory, _, _ = transport
    conn.response = []
    with SchannelAuthenticator().session(SETTINGS, b"certificate", b"key") as session:
        assert not session.authenticated
        assert "defaultNamingContext" in session.errors[0]
    conn.unbind.assert_called_once()
    assert not directory.exists()


@pytest.mark.parametrize("stage", ["open", "who_am_i", "search"])
def test_setup_disconnect_is_redacted_and_always_cleans_up(transport, stage):
    conn, directory, _, _ = transport
    method = conn.extend.standard.who_am_i if stage == "who_am_i" else getattr(conn, stage)
    method.side_effect = LDAPSocketReceiveError("secret-bearing exception")
    with SchannelAuthenticator().session(SETTINGS, b"certificate", b"key") as session:
        assert not session.authenticated
        assert "LDAPSocketReceiveError" in session.errors[0]
        assert "secret" not in session.errors[0]
    conn.unbind.assert_called_once()
    assert not directory.exists()


def test_interrupted_setup_always_closes_connection_and_removes_key(transport):
    conn, directory, _, _ = transport
    conn.open.side_effect = KeyboardInterrupt
    with (
        pytest.raises(KeyboardInterrupt),
        SchannelAuthenticator().session(SETTINGS, b"certificate", b"key"),
    ):
        pytest.fail("interrupted setup must not yield a session")
    conn.unbind.assert_called_once()
    assert not directory.exists()


def test_shell_exception_closes_connection_and_removes_key(transport):
    conn, directory, _, _ = transport
    with (
        pytest.raises(RuntimeError, match="shell failure"),
        SchannelAuthenticator().session(SETTINGS, b"certificate", b"key"),
    ):
        raise RuntimeError("shell failure")
    conn.unbind.assert_called_once()
    assert not directory.exists()


@pytest.mark.parametrize(("timeout", "seconds"), [(10.0, 10), (0.5, 1)])
def test_schannel_uses_a_timeout_accepted_by_real_ldap3_socket_setup(monkeypatch, timeout, seconds):
    """Exercise ldap3's Unix timeval packing, substituting only network I/O."""
    sock = Mock(family=socket.AF_INET)
    monkeypatch.setattr("ldap3.strategy.base.socket.socket", Mock(return_value=sock))
    monkeypatch.setattr("ldap3.strategy.base.system", lambda: "Linux")
    monkeypatch.setattr(Tls, "wrap_socket", Mock(return_value=True))

    def connection(server, **kwargs):
        conn = Connection(server, **kwargs)
        conn.extend.standard.who_am_i = Mock(return_value="u:EXAMPLE\\operator")
        conn.search = Mock(return_value=True)
        conn.response = [{"raw_attributes": {"defaultNamingContext": [b"DC=example,DC=test"]}}]
        return conn

    monkeypatch.setattr("ce2t.transport.cert_auth.Connection", connection)
    with SchannelAuthenticator().session(
        replace(SETTINGS, connect_timeout=timeout), b"certificate", b"key"
    ) as session:
        assert session.authenticated, session.errors
        sock.setsockopt.assert_any_call(
            socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("LL", seconds, 0)
        )
    sock.close.assert_called_once()


def test_socket_packing_failure_is_reported_and_cleans_up(transport):
    conn, directory, _, _ = transport
    conn.open.side_effect = struct.error("secret-bearing details")
    with SchannelAuthenticator().session(SETTINGS, b"certificate", b"key") as session:
        assert not session.authenticated
        assert "secret" not in repr(session.errors)
    conn.unbind.assert_called_once()
    assert not directory.exists()


@pytest.mark.parametrize(
    ("cause", "hint"),
    [
        ("[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate", "not trusted"),
        ("certificate does not validate: certificate_verify_failed", "verification failed"),
        ("certificate secret doesn't match any name in ['dc.test']", "DC_HOST_NAME"),
        ("certificate has expired", "validity period"),
        ("[Errno 111] Connection refused", "port 636"),
        ("timed out", "timed out"),
    ],
)
def test_known_schannel_failure_reports_safe_diagnostics(transport, cause, hint):
    conn, directory, _, _ = transport
    conn.open.side_effect = LDAPSocketOpenError(cause + " secret-bearing exception")
    with SchannelAuthenticator().session(SETTINGS, b"certificate", b"key") as session:
        assert not session.authenticated
        assert hint in session.errors[0]
        assert "secret" not in repr(session.errors)
    assert not directory.exists()
