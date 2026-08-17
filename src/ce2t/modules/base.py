from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from ce2t.application.scan_service import AssessmentResult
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
