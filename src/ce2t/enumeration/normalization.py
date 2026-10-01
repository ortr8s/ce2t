from __future__ import annotations

from typing import Any
from uuid import UUID

from impacket.ldap.ldaptypes import LDAP_SID

from ce2t.models.constants import CT_FLAG_USE_LEGACY_PROVIDER
from ce2t.transport.interfaces import RawDirectoryEntry

RA_APPLICATION_POLICIES_ATTRIBUTE = "msPKI-RA-Application-Policies"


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


def ra_application_policy_oids(
    value: Any,
    schema_version: int,
    private_key_flags: int,
    errors: list[str],
) -> tuple[str, ...]:
    """Normalize both documented encodings of msPKI-RA-Application-Policies."""
    values = string_values(value)
    encoded = schema_version == 3 or (
        schema_version == 4
        and not (private_key_flags & CT_FLAG_USE_LEGACY_PROVIDER)
    )
    if schema_version not in {1, 2, 3, 4}:
        encoded = any("`" in item for item in values)
    if not encoded:
        return tuple(dict.fromkeys(item.strip() for item in values if item.strip()))

    policies: list[str] = []
    for item in values:
        tokens = item.split("`")
        if tokens and tokens[-1] == "":
            tokens.pop()
        if not tokens:
            continue
        if len(tokens) % 3:
            errors.append(f"Invalid encoded value for {RA_APPLICATION_POLICIES_ATTRIBUTE}")
            continue
        for index in range(0, len(tokens), 3):
            name, value_type, property_value = (
                token.strip() for token in tokens[index : index + 3]
            )
            if name.casefold() != RA_APPLICATION_POLICIES_ATTRIBUTE.casefold():
                continue
            if value_type.upper() != "PZPWSTR":
                errors.append(f"Invalid encoded value for {RA_APPLICATION_POLICIES_ATTRIBUTE}")
                continue
            policies.extend(oid for part in property_value.split(",") if (oid := part.strip()))
    return tuple(dict.fromkeys(policies))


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
