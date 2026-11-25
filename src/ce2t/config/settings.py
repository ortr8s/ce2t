from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Settings:
    workspace_root: Path = Path("workspaces")
    ldap_timeout_seconds: float = 10.0
    ldap_page_size: int = 500
    # ASCII art above the title at startup.
    show_banner: bool = True
