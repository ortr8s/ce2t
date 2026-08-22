from __future__ import annotations

from typing import Any
from uuid import UUID

from impacket.ldap.ldaptypes import LDAP_SID

from ce2t.transport.interfaces import RawDirectoryEntry


def string_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return string_value(value[0]) if value else ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def string_values(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    values = value if isinstance(value, (list, tuple)) else [value]
    return tuple(text for item in values if (text := string_value(item)))


def integer_value(value: Any, attribute: str, errors: list[str]) -> int:
    text = string_value(value)
    try:
        return int(text) if text else 0
    except ValueError:
        errors.append(f"Invalid integer value for {attribute}")
        return 0


def sid_from_bytes(value: bytes) -> str:
    try:
        return str(LDAP_SID(data=value).formatCanonical())
    except Exception as exc:  # parser boundary for untrusted protocol bytes
        raise ValueError("Invalid SID bytes") from exc


def sid_value(entry: RawDirectoryEntry, name: str = "objectSid") -> str:
    value = entry.value(name)
    if isinstance(value, str) and value.startswith("S-"):
        return value
    raw = entry.raw_values(name)
    if not raw:
        return ""
    try:
        return sid_from_bytes(raw[0])
    except ValueError:
        return ""


def stable_id(entry: RawDirectoryEntry, errors: list[str]) -> str:
    raw = entry.raw_values("objectGUID")
    if raw:
        try:
            return str(UUID(bytes_le=raw[0]))
        except ValueError:
            errors.append(f"Invalid objectGUID for {safe_name(entry)}; using DN identity")
    value = string_value(entry.value("objectGUID"))
    return value or entry.dn.casefold()


def safe_name(entry: RawDirectoryEntry) -> str:
    return string_value(entry.value("cn")) or "unnamed object"


def dns_name_from_dn(distinguished_name: str) -> str:
    labels = [
        component[3:]
        for component in distinguished_name.split(",")
        if component.upper().startswith("DC=")
    ]
    return ".".join(labels)
