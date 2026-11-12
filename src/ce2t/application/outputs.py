from __future__ import annotations

import os
from pathlib import Path
from typing import BinaryIO

from ce2t.application.contract import ModuleRunContext
from ce2t.application.options import boolean_option
from ce2t.exceptions import ConfigurationError


def output_pfx_password(context: ModuleRunContext) -> str:
    """Resolve output encryption without retaining the password in module options."""
    if not boolean_option(context.values, "ENCRYPT_PFX", default=False):
        return ""
    if not context.pfx_password:
        raise ConfigurationError("ENCRYPT_PFX requires a non-empty password at run")
    return context.pfx_password


def create_private(path: Path, label: str = "OUTPUT") -> BinaryIO:
    """Create a private file exclusively; reject existing paths and symlinks.

    Use label as the option name in errors.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ConfigurationError(f"{label} {path} already exists; choose a new path") from exc
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"{label} {path} cannot be created ({_reason(exc)})") from exc
    return os.fdopen(descriptor, "wb")


def require_creatable(path: Path, label: str = "OUTPUT") -> None:
    """Refuse a path create_private would refuse, without creating anything.

    For a caller about to do work whose result goes to this file; the path is still
    claimed with create_private once that work starts.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        parent = path.parent
        if not parent.is_dir():
            reason = "No such file or directory"
        elif not os.access(parent, os.W_OK | os.X_OK):
            reason = "Permission denied"
        else:
            return
        raise ConfigurationError(f"{label} {path} cannot be created ({reason})") from None
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"{label} {path} cannot be created ({_reason(exc)})") from exc
    raise ConfigurationError(f"{label} {path} already exists; choose a new path")


def _reason(exc: OSError | ValueError) -> str:
    # A ValueError is a path the system cannot express at all, such as one holding a NUL.
    return (exc.strerror if isinstance(exc, OSError) else None) or "invalid path"
