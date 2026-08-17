from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class RawDirectoryEntry:
    dn: str
    attributes: dict[str, Any]
    raw_attributes: dict[str, list[bytes]]

    def value(self, name: str, default: Any = None) -> Any:
        return self.attributes.get(name, default)

    def raw_values(self, name: str) -> tuple[bytes, ...]:
        return tuple(self.raw_attributes.get(name, ()))


class DirectoryTransport(Protocol):
    @property
    def connected(self) -> bool: ...

    @property
    def security_summary(self) -> str: ...

    def connect(self) -> None: ...

    def close(self) -> None: ...

    def search(
        self,
        base: str,
        ldap_filter: str,
        attributes: Sequence[str],
        *,
        scope: str = "SUBTREE",
        security_descriptor_flags: int | None = None,
    ) -> list[RawDirectoryEntry]: ...
