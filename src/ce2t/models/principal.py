from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Principal:
    sid: str
    name: str
    distinguished_name: str
    principal_type: str
    token_sids: frozenset[str]
    privileged: bool
