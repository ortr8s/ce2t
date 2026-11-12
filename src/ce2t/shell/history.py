"""Keep credentials out of the interactive command history, including rejected input."""
from __future__ import annotations

import shlex

from prompt_toolkit.history import InMemoryHistory


class ShellHistory(InMemoryHistory):
    def __init__(self, sensitive_names: frozenset[str]) -> None:
        super().__init__()
        self._sensitive_names = sensitive_names

    def append_string(self, string: str) -> None:
        try:
            tokens = shlex.split(string)
        except ValueError:
            # An unfinished quote may enclose a secret; malformed input is not useful history.
            return
        if (
            len(tokens) >= 2
            and tokens[0].casefold() == "set"
            and tokens[1].upper() in self._sensitive_names
        ):
            return
        super().append_string(string)
