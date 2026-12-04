from __future__ import annotations

import shlex
from collections.abc import Iterable

from prompt_toolkit.completion import CompleteEvent, Completer, Completion
from prompt_toolkit.document import Document

from ce2t.shell.command_registry import CommandRegistry
from ce2t.shell.session_context import RuntimeContext

OPTION_VALUES = {
    "ENCRYPT_PFX": ("true", "false"),
    "USE_LDAPS": ("true", "false"),
    "TLS_VERIFY": ("true", "false"),
    "AUTH_METHOD": ("password", "ntlm_hash", "kerberos"),
    "DRY_RUN": ("true", "false"),
    "METHOD": ("schannel", "pkinit"),
    "AUTO": ("true", "false"),
    "GRANT_ENROLL": ("true", "false"),
    "SMB2_SUPPORT": ("true", "false"),
    "RECOVER_NT_HASH": ("true", "false"),
    "SAN": ("csr", "attribute", "both"),
    "PROTOCOL": ("icpr", "wcce"),
    "OPERATION": ("GRANT_OFFICER", "PUBLISH_TEMPLATE"),
    "COERCE": ("auto", "listen"),
}

# METHODS takes several of these at once, in the order they are tried.
COERCION_METHODS = ("petitpotam", "printerbug", "dfscoerce", "shadowcoerce", "mseven")

# These modules create the template TEMPLATE names, so the names the latest scan holds are
# the ones it cannot take; the name is typed by hand there.
TEMPLATE_CREATING_MODULES = frozenset({"exploit/esc5"})


def _completion_words(text: str) -> tuple[list[str], str, int] | None:
    """Decode shell words while retaining the raw span of an unfinished quoted word."""
    start = 0
    quote = ""
    escaped = False
    for index, character in enumerate(text):
        if escaped:
            escaped = False
        elif character == "\\" and quote != "'":
            escaped = True
        elif quote:
            if character == quote:
                quote = ""
        elif character in {"'", '"'}:
            quote = character
        elif character in " \t\r\n":
            start = index + 1
    # Wait for the escaped character before offering a replacement.
    if escaped:
        return None
    words = shlex.split(text[:start])
    current = shlex.split(text[start:] + quote)
    return words, current[0] if current else "", len(text) - start


class ShellCompleter(Completer):
    """Complete the command name, then the arguments that command accepts."""

    def __init__(self, context: RuntimeContext, registry: CommandRegistry) -> None:
        self._context = context
        self._registry = registry

    def get_completions(
        self, document: Document, complete_event: CompleteEvent
    ) -> Iterable[Completion]:
        parsed = _completion_words(document.text_before_cursor)
        if parsed is None:
            return
        words, current, raw_length = parsed
        for candidate in self._candidates(words, current):
            if candidate.casefold().startswith(current.casefold()):
                if words and words[0].casefold() == "set" and "=" in current:
                    name, _, value = candidate.partition("=")
                    replacement = f"{name}={shlex.quote(value)}"
                else:
                    replacement = shlex.quote(candidate)
                yield Completion(replacement, start_position=-raw_length)

    def _candidates(self, words: list[str], current: str) -> list[str]:
        if not words:
            return [command.name for command in self._registry.all()]
        command, args = words[0].casefold(), words[1:]
        if command == "set" and "=" in current:
            # The value of the pair being typed, kept behind the name the completion replaces.
            name, _, value = current.partition("=")
            return [f"{name}={choice}" for choice in self._option_values(name.upper(), value)]
        if command in {"set", "unset"} and not args:
            return self._option_names()
        if command == "set" and all("=" in argument for argument in args):
            return self._option_names()
        if command == "set" and len(args) == 1:
            return self._option_values(args[0].upper(), current)
        if command == "export" and not args:
            return ["options"]
        if command == "use" and not args:
            return [module.name for module in self._context.module_registry.all()]
        if command == "show" and not args:
            return [
                "modules", "options", "findings", "finding", "rollbacks", "data", "loot",
                "workspaces",
            ]
        if command == "show" and [arg.casefold() for arg in args] == ["data"]:
            return ["all", "ca", "template", "export"]
        if command == "show" and [arg.casefold() for arg in args] == ["data", "template"]:
            return list(self._context.workspace.last_scan_template_names())
        if command == "show" and [arg.casefold() for arg in args] == ["finding"]:
            return [finding.id for finding in self._context.latest_findings]
        if command == "workspace" and not args:
            return ["new", "load", "list"]
        if command == "workspace" and [arg.casefold() for arg in args] == ["load"]:
            return list(self._context.workspace_store.list_workspaces())
        return []

    def _option_values(self, name: str, current: str) -> list[str]:
        """Values an option takes: a fixed set, names the latest scan holds, or loot IDs."""
        if name in OPTION_VALUES:
            return list(OPTION_VALUES[name])
        if name == "METHODS":
            return self._method_lists(current)
        if name == "FINDING_ID":
            return [finding.id for finding in self._context.latest_findings]
        if name == "CA":
            return list(self._context.workspace.last_scan_ca_names())
        if name == "TEMPLATE":
            module = self._context.current_module
            if module is not None and module.name in TEMPLATE_CREATING_MODULES:
                return []
            return list(self._context.workspace.last_scan_template_names())
        return self._loot_ids(name)

    def _method_lists(self, current: str) -> list[str]:
        """METHODS is a comma-separated list, so complete the method after the last comma."""
        head, separator, _ = current.rpartition(",")
        chosen = {name.strip().casefold() for name in head.split(",")}
        return [head + separator + name for name in COERCION_METHODS if name not in chosen]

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
