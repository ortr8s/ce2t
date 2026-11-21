from __future__ import annotations

from dataclasses import replace

from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.ccache import ResolvedCCache
from ce2t.transport.interfaces import DirectoryTransport
from ce2t.transport.ldap import Ldap3DirectoryTransport


class SessionManager:
    """Own the directory session and in-memory credentials for CA connections."""

    def __init__(self) -> None:
        self._directory: DirectoryTransport | None = None
        self._identity: tuple[str, str] | None = None
        self._credentials: CredentialMaterial | None = None
        self._settings: ConnectionSettings | None = None
        self._ccache: ResolvedCCache | None = None

    def credentials_copy(self) -> CredentialMaterial:
        """Return a short-lived copy that the caller must clear after use."""
        if not self.connected or self._credentials is None:
            raise RuntimeError("No authenticated session credentials")
        return replace(self._credentials)

    @property
    def identity(self) -> tuple[str, str] | None:
        """Non-secret (domain, username) bound to the current directory session."""
        return self._identity

    @property
    def settings(self) -> ConnectionSettings | None:
        """Settings the session connected with, including values resolved at connect."""
        return self._settings

    @property
    def connected(self) -> bool:
        return bool(self._directory and self._directory.connected)

    @property
    def directory(self) -> DirectoryTransport:
        if self._directory is None or not self._directory.connected:
            raise RuntimeError("No authenticated directory session")
        return self._directory

    def connect(
        self,
        settings: ConnectionSettings,
        credentials: CredentialMaterial,
        ccache: ResolvedCCache | None = None,
    ) -> DirectoryTransport:
        """Bind and own the session. A temporary ccache, if given, is deleted on disconnect."""
        try:
            self.disconnect()
            directory = Ldap3DirectoryTransport(settings, credentials)
            directory.connect()
            self._directory = directory
            self._identity = (settings.domain, credentials.username)
            self._credentials = replace(credentials)
            self._settings = settings
            self._ccache = ccache
            return directory
        except BaseException:
            if ccache is not None:
                ccache.cleanup()
            raise
        finally:
            credentials.clear()

    def disconnect(self) -> None:
        self._identity = None
        self._settings = None
        if self._credentials is not None:
            self._credentials.clear()
            self._credentials = None
        if self._ccache is not None:
            self._ccache.cleanup()
            self._ccache = None
        directory, self._directory = self._directory, None
        if directory is not None:
            directory.close()
