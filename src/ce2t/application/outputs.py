from __future__ import annotations

import os
from pathlib import Path
from typing import BinaryIO

from ce2t.exceptions import ConfigurationError


def create_private(path: Path, label: str = "OUTPUT") -> BinaryIO:
    """Create a private file exclusively; reject existing paths and symlinks.

    Use label as the option name in errors.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ConfigurationError(f"{label} {path} already exists; choose a new path") from exc
    except OSError as exc:
        raise ConfigurationError(f"{label} {path} cannot be created ({exc.strerror})") from exc
    return os.fdopen(descriptor, "wb")
