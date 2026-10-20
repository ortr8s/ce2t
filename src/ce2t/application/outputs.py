"""Creating files that hold credential material: operator-chosen path, private, never reused."""
from __future__ import annotations

import os
from pathlib import Path
from typing import BinaryIO

from ce2t.exceptions import ConfigurationError


def create_private(path: Path, label: str = "OUTPUT") -> BinaryIO:
    """Create a new file only the operator can read; label names the option in any error.

    O_EXCL never reuses an existing file, whose mode would survive, and never follows a link.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ConfigurationError(f"{label} {path} already exists; choose a new path") from exc
    except OSError as exc:
        raise ConfigurationError(f"{label} {path} cannot be created ({exc.strerror})") from exc
    return os.fdopen(descriptor, "wb")
