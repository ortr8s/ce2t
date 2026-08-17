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
    monkeypatch.setattr(
        "ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory
    )
    credentials = CredentialMaterial(username="user@example.test", secret="temporary-secret")
    manager = SessionManager()
    manager.connect(
        ConnectionSettings(
            target="192.0.2.10", server_name="dc.example.test", domain="example.test"
        ),
        credentials,
    )
    assert credentials.secret == ""
    manager.disconnect()
