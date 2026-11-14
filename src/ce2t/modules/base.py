from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.models import Finding


@dataclass(frozen=True, slots=True)
class ModuleOption:
    name: str
    required: bool = False
    default: str | None = None
    description: str = ""
    sensitive: bool = False
    # Kind of registered file ("PFX", "KEY") a loot ID may stand for in place of a path.
    artifact: str = ""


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
            if option.required and not values.get(option.name, option.default or "").strip()
        ]

    def bind_finding(self, finding: Finding) -> dict[str, str]:
        """Option values derived from a finding; empty when the module has no preset."""
        return {}

    @abstractmethod
    def run(self, context: ModuleRunContext) -> ModuleResult:
        """Run the operator-facing orchestration."""
