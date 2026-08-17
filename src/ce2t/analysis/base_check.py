from __future__ import annotations

from abc import ABC, abstractmethod

from ce2t.models import CollectionSnapshot, Finding


class BaseCheck(ABC):
    esc_id: str
    name: str

    @abstractmethod
    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        """Evaluate normalized evidence without network or persistence access."""
