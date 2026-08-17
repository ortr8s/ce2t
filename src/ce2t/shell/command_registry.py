from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable


class BaseCommand(ABC):
    name: str
    description: str

    @abstractmethod
    def execute(self, args: list[str]) -> bool:
        """Execute and return whether the shell should continue."""


class CommandRegistry:
    def __init__(self, commands: Iterable[BaseCommand] = ()) -> None:
        self._commands: dict[str, BaseCommand] = {}
        for command in commands:
            self.register(command)

    def register(self, command: BaseCommand) -> None:
        self._commands[command.name] = command

    def get(self, name: str) -> BaseCommand | None:
        return self._commands.get(name.casefold())

    def all(self) -> tuple[BaseCommand, ...]:
        return tuple(self._commands[name] for name in sorted(self._commands))
