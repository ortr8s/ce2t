from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from ce2t.exceptions import ConfigurationError
from ce2t.models import CollectionSnapshot, Finding
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.interfaces import DirectoryTransport
from ce2t.workspace.store import WorkspaceDatabase


@dataclass(frozen=True, slots=True)
class Artifact:
    """A file a module produced. Credential material stays on disk, never in the result."""

    kind: str
    path: str
    detail: str = ""
    principal: str = ""


@dataclass(frozen=True, slots=True)
class ModuleResult:
    status: str
    findings: tuple[Finding, ...] = ()
    messages: tuple[str, ...] = ()
    artifacts: tuple[Artifact, ...] = ()
    snapshot: CollectionSnapshot | None = None


@dataclass(frozen=True, slots=True)
class ModuleRunContext:
    directory: DirectoryTransport | None
    domain: str
    username: str
    workspace: WorkspaceDatabase
    values: Mapping[str, str] = field(default_factory=dict, repr=False)
    connection: ConnectionSettings | None = None
    credentials: CredentialMaterial | None = field(default=None, repr=False)
    target_user: str = ""
    ca_server: str = ""
    ca_address: str = ""
    progress: Callable[[str], None] = field(default=lambda _: None, repr=False)
    # Plain output of an interactive session a module opens; progress when not given.
    write: Callable[[str], None] | None = field(default=None, repr=False)
    pfx_password: str = field(default="", repr=False)

    def require_directory(self) -> DirectoryTransport:
        if self.directory is None:
            raise ConfigurationError("This operation requires an authenticated directory session")
        return self.directory
