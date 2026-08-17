from __future__ import annotations

from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.interfaces import DirectoryTransport
from ce2t.transport.ldap import Ldap3DirectoryTransport


class SessionManager:
    """Sole owner of the authenticated directory session."""

    def __init__(self) -> None:
        self._directory: DirectoryTransport | None = None

    @property
    def connected(self) -> bool:
        return bool(self._directory and self._directory.connected)

    @property
    def directory(self) -> DirectoryTransport:
        if self._directory is None or not self._directory.connected:
            raise RuntimeError("No authenticated directory session")
        return self._directory

    def connect(
        self, settings: ConnectionSettings, credentials: CredentialMaterial
    ) -> DirectoryTransport:
        self.disconnect()
        directory = Ldap3DirectoryTransport(settings, credentials)
        try:
            directory.connect()
            self._directory = directory
            return directory
        finally:
            credentials.clear()

    def disconnect(self) -> None:
        if self._directory is not None:
            self._directory.close()
            self._directory = None
