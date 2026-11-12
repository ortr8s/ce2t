"""Shared parsing for module options."""
from __future__ import annotations

from collections.abc import Mapping

from ce2t.exceptions import ConfigurationError

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})
# cryptography bounds a common name by its encoded UTF-8 length.
SUBJECT_LIMIT = 64


def request_id_option(values: Mapping[str, str]) -> int:
    raw = values.get("REQUEST_ID", "").strip()
    message = "REQUEST_ID must be a positive integer between 1 and 4294967295"
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(message) from exc
    if not 1 <= value <= 0xFFFFFFFF:
        raise ConfigurationError(message)
    return value


def subject_option(values: Mapping[str, str], default: str) -> str:
    """The subject common name of a request: SUBJECT, or the caller's default when unset."""
    subject = values.get("SUBJECT", "").strip() or default
    message = f"SUBJECT must be 1 to {SUBJECT_LIMIT} UTF-8 bytes without control characters"
    try:
        size = len(subject.encode("utf-8"))
    except UnicodeError as exc:
        raise ConfigurationError(message) from exc
    if (
        not subject
        or size > SUBJECT_LIMIT
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in subject)
    ):
        raise ConfigurationError(message)
    return subject


def boolean_option(values: Mapping[str, str], name: str, *, default: bool) -> bool:
    """Parse a module flag, using its default when the option is absent or blank."""
    raw = values.get(name, "").strip().casefold()
    if not raw:
        return default
    if raw in TRUE_VALUES:
        return True
    if raw in FALSE_VALUES:
        return False
    raise ConfigurationError(f"{name} must be true or false")
