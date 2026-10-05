from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field

from ce2t.application.scan_service import AssessmentResult
from ce2t.transport.auth import CredentialMaterial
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
class ModuleRunContext:
    directory: DirectoryTransport
    domain: str
    username: str
    workspace: WorkspaceDatabase
    credentials: CredentialMaterial | None = field(default=None, repr=False)
    target_user: str = ""
    ca_server: str = ""
    ca_address: str = ""
    progress: Callable[[str], None] = field(default=lambda _: None, repr=False)


class BaseModule(ABC):
    name: str
    description: str
    options: tuple[ModuleOption, ...] = ()

    def validate(self, values: dict[str, str]) -> list[str]:
        return [
            option.name
            for option in self.options
            if option.required and not values.get(option.name, option.default or "")
        ]

    @abstractmethod
    def run(self, context: ModuleRunContext) -> AssessmentResult:
        """Run the operator-facing orchestration."""
