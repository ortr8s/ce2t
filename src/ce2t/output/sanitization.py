from __future__ import annotations

import unicodedata


def terminal_safe(value: object) -> str:
    text = str(value)
    return "".join(
        character
        for character in text
        if character in "\n\t" or not unicodedata.category(character).startswith("C")
    )
