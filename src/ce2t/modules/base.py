from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from ce2t.exceptions import ConfigurationError
from ce2t.models import CollectionSnapshot, ExploitPath, Finding
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.interfaces import DirectoryTransport
from ce2t.workspace.store import WorkspaceDatabase


@dataclass(frozen=True, slots=True)
class ModuleOption:
    name: str
    required: bool = False
    default: str | None = None
    description: str = ""
    sensitive: bool = False


@dataclass(frozen=True, slots=True)
class Artifact:
    """A file a module produced. Credential material stays on disk, never in the result."""

    kind: str
    path: str
    detail: str = ""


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
    values: Mapping[str, str] = field(default_factory=dict)
    connection: ConnectionSettings | None = None
    credentials: CredentialMaterial | None = field(default=None, repr=False)
    target_user: str = ""
    ca_server: str = ""
    ca_address: str = ""
    progress: Callable[[str], None] = field(default=lambda _: None, repr=False)

    def require_directory(self) -> DirectoryTransport:
        if self.directory is None:
            raise ConfigurationError("This operation requires an authenticated directory session")
        return self.directory


class BaseModule(ABC):
    name: str
    description: str
    options: tuple[ModuleOption, ...] = ()
    requires_session: bool = True
    # ESC findings whose references bind_finding() knows how to turn into option values.
    preset_esc_ids: frozenset[str] = frozenset()

    def validate(self, values: dict[str, str]) -> list[str]:
        return [
            option.name
            for option in self.options
            if option.required and not values.get(option.name, option.default or "")
        ]

    def bind_finding(self, finding: Finding, path: ExploitPath) -> dict[str, str]:
        """Option values derived from one exploit path; empty when the module has no preset."""
        return {}

    @abstractmethod
    def run(self, context: ModuleRunContext) -> ModuleResult:
        """Run the operator-facing orchestration."""
