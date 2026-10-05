import pytest

from ce2t.application.session_manager import SessionManager
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial


class FakeDirectory:
    def __init__(self, settings, credentials) -> None:
        self.settings = settings
        self.credentials = credentials
        self.connected = False
        self.security_summary = "fake"

    def connect(self) -> None:
        assert self.credentials.secret == "temporary-secret"
        self.connected = True

    def close(self) -> None:
        self.connected = False


def test_session_manager_clears_caller_secret(monkeypatch) -> None:
    monkeypatch.setattr("ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory)
    credentials = CredentialMaterial(username="user@example.test", secret="temporary-secret")
    manager = SessionManager()
    manager.connect(
        ConnectionSettings(
            target="192.0.2.10", server_name="dc.example.test", domain="example.test"
        ),
        credentials,
    )
    assert credentials.secret == ""
    assert manager.identity == ("example.test", "user@example.test")
    copy = manager.credentials_copy()
    assert copy.secret == "temporary-secret"
    copy.clear()
    retained = manager._credentials
    assert retained.secret == "temporary-secret"
    manager.disconnect()
    assert manager.identity is None
    assert retained.secret == ""
    with pytest.raises(RuntimeError, match="No authenticated session"):
        manager.credentials_copy()


def test_failed_reconnect_discards_old_and_new_credentials(monkeypatch) -> None:
    monkeypatch.setattr("ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory)
    manager = SessionManager()
    settings = ConnectionSettings(target="dc", server_name="dc", domain="example.test")
    manager.connect(settings, CredentialMaterial("old", "temporary-secret"))
    retained = manager._credentials

    def fail(self):
        raise RuntimeError("bind failed")

    monkeypatch.setattr(FakeDirectory, "connect", fail)
    new = CredentialMaterial("new", "new-secret")
    with pytest.raises(RuntimeError, match="bind failed"):
        manager.connect(settings, new)
    assert not manager.connected
    assert manager.identity is None
    assert retained.secret == new.secret == ""
    with pytest.raises(RuntimeError, match="No authenticated session"):
        manager.credentials_copy()


def test_disconnect_clears_credentials_even_if_close_fails(monkeypatch) -> None:
    monkeypatch.setattr("ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory)
    manager = SessionManager()
    manager.connect(
        ConnectionSettings(target="dc", server_name="dc", domain="example.test"),
        CredentialMaterial("actor", "temporary-secret"),
    )
    retained = manager._credentials

    def fail(self):
        raise RuntimeError("close failed")

    monkeypatch.setattr(FakeDirectory, "close", fail)
    with pytest.raises(RuntimeError, match="close failed"):
        manager.disconnect()
    assert retained.secret == ""
    assert not manager.connected
    assert manager.identity is None
