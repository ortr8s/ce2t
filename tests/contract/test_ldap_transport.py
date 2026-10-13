from __future__ import annotations

import ssl
from pathlib import Path

import pytest

from ce2t.exceptions import TransportError
from ce2t.transport.auth import AuthMethod, ConnectionSettings, CredentialMaterial
from ce2t.transport.ldap import Ldap3DirectoryTransport


class FakeTls:
    last_kwargs = None

    def __init__(self, **kwargs):
        type(self).last_kwargs = kwargs


class FakeServer:
    last_kwargs = None

    def __init__(self, *args, **kwargs):
        type(self).last_kwargs = kwargs
        self.args = args
        self.kwargs = kwargs


class FakeConnection:
    fail_open = False
    last_kwargs = None

    def __init__(self, server, **kwargs):
        type(self).last_kwargs = kwargs
        self.server = server
        self.password = kwargs["password"]
        self.bound = False

    def open(self):
        if self.fail_open:
            raise OSError("fixture connection failure")

    def bind(self):
        self.bound = True
        return True

    def unbind(self):
        self.bound = False


class SearchOnlyConnection:
    bound = True

    def __init__(self) -> None:
        self.search_kwargs = None
        self.response = [
            {
                "type": "searchResEntry",
                "dn": "",
                "attributes": {"defaultNamingContext": "DC=example,DC=test"},
                "raw_attributes": {},
            }
        ]

        class Standard:
            @staticmethod
            def paged_search(**kwargs):
                raise AssertionError("BASE search must not use paging")

        class Extend:
            standard = Standard()

        self.extend = Extend()

    def search(self, **kwargs):
        self.search_kwargs = kwargs
        return True


def test_verified_tls_is_default_and_password_is_discarded(monkeypatch) -> None:
    monkeypatch.setattr("ce2t.transport.ldap.Tls", FakeTls)
    monkeypatch.setattr("ce2t.transport.ldap.Server", FakeServer)
    monkeypatch.setattr("ce2t.transport.ldap.Connection", FakeConnection)
    transport = Ldap3DirectoryTransport(
        ConnectionSettings(
            dc_ip="192.0.2.10", dc_host_name="dc.example.test", domain="example.test"
        ),
        CredentialMaterial(username="operator@example.test", secret="temporary-secret"),
    )
    transport.connect()
    assert FakeTls.last_kwargs["validate"] == ssl.CERT_REQUIRED
    assert FakeTls.last_kwargs["valid_names"] == ["dc.example.test"]
    assert FakeServer.last_kwargs["get_info"] == "NO_INFO"
    assert FakeConnection.last_kwargs["check_names"] is False
    assert FakeConnection.last_kwargs["receive_timeout"] == 10
    assert transport._connection.password is None


@pytest.mark.parametrize(
    ("method", "username", "expected_authentication", "expected_bind_user"),
    [
        ("password", "operator", "SIMPLE", "operator@example.test"),
        (
            "password",
            "operator@example.test",
            "SIMPLE",
            "operator@example.test",
        ),
        ("ntlm_hash", "operator", "NTLM", "EXAMPLE\\operator"),
        (
            "ntlm_hash",
            "operator@example.test",
            "NTLM",
            "EXAMPLE\\operator",
        ),
    ],
)
def test_bind_accepts_samaccountname_and_upn_for_every_auth_method(
    monkeypatch,
    method,
    username,
    expected_authentication,
    expected_bind_user,
) -> None:
    monkeypatch.setattr("ce2t.transport.ldap.Tls", FakeTls)
    monkeypatch.setattr("ce2t.transport.ldap.Server", FakeServer)
    monkeypatch.setattr("ce2t.transport.ldap.Connection", FakeConnection)
    transport = Ldap3DirectoryTransport(
        ConnectionSettings(
            dc_ip="192.0.2.10",
            dc_host_name="dc.example.test",
            domain="example.test",
        ),
        CredentialMaterial(
            username=username,
            secret="temporary-secret",
            method=AuthMethod(method),
        ),
    )

    transport.connect()

    assert FakeConnection.last_kwargs["authentication"] == expected_authentication
    assert FakeConnection.last_kwargs["user"] == expected_bind_user


def test_connection_error_does_not_contain_secret(monkeypatch) -> None:
    class FailingConnection(FakeConnection):
        fail_open = True

    monkeypatch.setattr("ce2t.transport.ldap.Tls", FakeTls)
    monkeypatch.setattr("ce2t.transport.ldap.Server", FakeServer)
    monkeypatch.setattr("ce2t.transport.ldap.Connection", FailingConnection)
    transport = Ldap3DirectoryTransport(
        ConnectionSettings(
            dc_ip="192.0.2.10", dc_host_name="dc.example.test", domain="example.test"
        ),
        CredentialMaterial(username="operator@example.test", secret="temporary-secret"),
    )
    with pytest.raises(TransportError) as raised:
        transport.connect()
    assert "temporary-secret" not in str(raised.value)


def test_explicit_plaintext_ldap_uses_port_389(monkeypatch) -> None:
    monkeypatch.setattr("ce2t.transport.ldap.Server", FakeServer)
    monkeypatch.setattr("ce2t.transport.ldap.Connection", FakeConnection)
    transport = Ldap3DirectoryTransport(
        ConnectionSettings(
            dc_ip="192.0.2.10",
            dc_host_name="",
            domain="example.test",
            use_ldaps=False,
            ca_file=Path("/path/ignored/without/ldaps"),
        ),
        CredentialMaterial(username="operator", secret="temporary-secret"),
    )

    transport.connect()

    assert FakeServer.last_kwargs["port"] == 389
    assert FakeServer.last_kwargs["use_ssl"] is False
    assert FakeServer.last_kwargs["tls"] is None
    assert transport.security_summary == "LDAP (UNENCRYPTED)"


def test_base_search_does_not_send_paged_results_control() -> None:
    transport = Ldap3DirectoryTransport(
        ConnectionSettings(
            dc_ip="192.0.2.10", dc_host_name="dc.example.test", domain="example.test"
        ),
        CredentialMaterial(username="operator@example.test", secret="temporary-secret"),
    )
    connection = SearchOnlyConnection()
    transport._connection = connection  # type: ignore[assignment]

    entries = transport.search(
        "", "(objectClass=*)", ["defaultNamingContext"], scope="BASE"
    )

    assert entries[0].value("defaultNamingContext") == "DC=example,DC=test"
    assert connection.search_kwargs["search_scope"] == "BASE"
