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
        # Every KEY=VALUE pair names its own option, so the name of each token counts, and
        # a value that reads like a secret's name costs nothing but a line of history.
        names = {token.partition("=")[0].upper() for token in tokens[1:]}
        if len(tokens) >= 2 and tokens[0].casefold() == "set" and names & self._sensitive_names:
            return
        super().append_string(string)
