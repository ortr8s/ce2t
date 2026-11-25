from __future__ import annotations

import getpass
import shlex
from collections.abc import Callable

from prompt_toolkit import PromptSession

from ce2t import __version__
from ce2t.config.settings import Settings
from ce2t.exceptions import CE2TError
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.command_registry import CommandRegistry
from ce2t.shell.commands import build_command_registry
from ce2t.shell.completer import ShellCompleter
from ce2t.shell.history import ShellHistory
from ce2t.shell.session_context import SENSITIVE_OPTION_NAMES, RuntimeContext

ART = r"""  ____   _____   ____    _____
 / ___| | ____| |___ \  |_   _|
| |     |  _|     __) |   | |
| |___  | |___   / __/    | |
 \____| |_____| |_____|   |_|"""


def banner(version: str) -> str:
    lines = ART.splitlines()
    lines[-1] += f" v{version}"
    width = max(len(line) for line in lines)
    return "\n".join([*lines, "by @ortr8s".rjust(width)])


class InteractiveShell:
    def __init__(
        self,
        context: RuntimeContext,
        renderer: ConsoleRenderer,
        secret_reader: Callable[[str], str] = getpass.getpass,
        confirm_reader: Callable[[str], str] = input,
    ) -> None:
        self.context = context
        self.renderer = renderer
        self.registry: CommandRegistry = build_command_registry(
            context, renderer, secret_reader, confirm_reader
        )
        self.session: PromptSession[str] = PromptSession(
            history=ShellHistory(SENSITIVE_OPTION_NAMES | frozenset(
                option.name
                for module in context.module_registry.all()
                for option in module.options
                if option.sensitive
            )),
            completer=ShellCompleter(context, self.registry),
        )

    @classmethod
    def create_default(cls) -> InteractiveShell:
        return cls(RuntimeContext(Settings()), ConsoleRenderer())

    def prompt(self) -> str:
        if self.context.current_module is None:
            return "ce2t > "
        return f"ce2t ({self.context.current_module.name}) > "

    def dispatch(self, line: str) -> bool:
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            self.renderer.error(f"Input error: {exc}")
            return True
        if not tokens:
            return True
        command = self.registry.get(tokens[0])
        if command is None:
            self.renderer.error(f"Unknown command: {tokens[0]}")
            return True
        try:
            return command.execute(tokens[1:])
        except (CE2TError, RuntimeError) as exc:
            self.renderer.error(exc)
            return True
        except EOFError:
            # Ctrl+D at a command's own prompt leaves the shell, as at the main prompt.
            raise
        except Exception as exc:
            self.renderer.error(
                f"Unexpected error ({type(exc).__name__}); the command did not complete"
            )
            return True

    def run(self) -> None:
        if self.context.settings.show_banner:
            # The art already names the tool and its version.
            self.renderer.message(banner(__version__), "bold green")
            self.renderer.message("AD [C]S Enumeration and Exploitation Tool", "bold green")
        else:
            self.renderer.message(
                f"CE2T {__version__} — AD [C]S Enumeration and Exploitation Tool", "bold green"
            )
        try:
            keep_running = True
            while keep_running:
                try:
                    keep_running = self.dispatch(self.session.prompt(self.prompt()))
                except KeyboardInterrupt:
                    continue
                except EOFError:
                    break
        finally:
            self.context.close()
