"""Shared parsing for module options."""
from __future__ import annotations

from collections.abc import Mapping

from ce2t.exceptions import ConfigurationError

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})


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
