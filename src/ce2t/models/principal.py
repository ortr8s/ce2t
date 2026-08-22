from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class PrincipalType(StrEnum):
    USER = "user"
    GROUP = "group"
    COMPUTER = "computer"
    BUILTIN = "builtin"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Principal:
    sid: str
    name: str
    distinguished_name: str
    principal_type: PrincipalType
    token_sids: frozenset[str]
    privileged: bool
    sam_account_name: str = ""
    user_principal_name: str = ""
    object_guid: str = ""

    @property
    def low_privileged(self) -> bool:
        return self.principal_type is not PrincipalType.UNKNOWN and not self.privileged

    @property
    def group_sids(self) -> frozenset[str]:
        return frozenset(sid for sid in self.token_sids if sid != self.sid)
