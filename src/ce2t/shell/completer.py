from __future__ import annotations

from collections.abc import Iterable

from prompt_toolkit.completion import CompleteEvent, Completer, Completion
from prompt_toolkit.document import Document

from ce2t.shell.command_registry import CommandRegistry
from ce2t.shell.session_context import RuntimeContext

OPTION_VALUES = {
    "ENCRYPT_PFX": ("true", "false"),
    "USE_LDAPS": ("true", "false"),
    "TLS_VERIFY": ("true", "false"),
    "AUTH_METHOD": ("password", "ntlm_hash"),
}


class ShellCompleter(Completer):
    """Complete the command name, then the arguments that command accepts."""

    def __init__(self, context: RuntimeContext, registry: CommandRegistry) -> None:
        self._context = context
        self._registry = registry

    def get_completions(
        self, document: Document, complete_event: CompleteEvent
    ) -> Iterable[Completion]:
        text = document.text_before_cursor
        words = text.split()
        current = words.pop() if words and not text[-1].isspace() else ""
        for candidate in self._candidates(words):
            if candidate.casefold().startswith(current.casefold()):
                yield Completion(candidate, start_position=-len(current))

    def _candidates(self, words: list[str]) -> list[str]:
        if not words:
            return [command.name for command in self._registry.all()]
        command, args = words[0].casefold(), words[1:]
        if command in {"set", "unset"} and not args:
            return self._option_names()
        if command == "set" and len(args) == 1:
            return list(OPTION_VALUES.get(args[0].upper(), ())) or self._loot_ids(args[0])
        if command == "use" and not args:
            return [module.name for module in self._context.module_registry.all()]
        if command == "show" and not args:
            return ["modules", "options", "findings", "finding", "rollbacks", "data", "loot"]
        if command == "show" and [arg.casefold() for arg in args] == ["data"]:
            return ["all", "ca", "template", "export"]
        if command == "show" and [arg.casefold() for arg in args] == ["finding"]:
            return [finding.id for finding in self._context.latest_findings]
        if command == "workspace" and not args:
            return ["new", "load", "list"]
        if command == "workspace" and [arg.casefold() for arg in args] == ["load"]:
            return list(self._context.workspace_store.list_workspaces())
        return []

    def _loot_ids(self, name: str) -> list[str]:
        """Loot IDs of the kind the option takes, for an option that accepts them."""
        module = self._context.current_module
        kinds = {
            option.artifact.casefold()
            for option in (module.options if module is not None else ())
            if option.name == name.upper() and option.artifact
        }
        return [
            str(record.id)
            for record in self._context.workspace.artifacts()
            if record.kind.casefold() in kinds
        ]

    def _option_names(self) -> list[str]:
        names = list(self._context.connection_values)
        if self._context.current_module is not None:
            names.extend(option.name for option in self._context.current_module.options)
        return names
