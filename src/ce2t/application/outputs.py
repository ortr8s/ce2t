from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from ce2t.application.contract import ModuleRunContext
from ce2t.application.options import boolean_option
from ce2t.codecs.certificate import CertificateMapping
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


@contextmanager
def create_private_atomic(path: Path, label: str = "OUTPUT") -> Iterator[BinaryIO]:
    """Create a private file that reaches path only once it was written whole.

    Content goes to a sibling temporary file and is moved onto path on a clean close; a
    failed write removes both. Existing paths and symlinks are refused by create_private.

    Use label as the option name in errors.
    """
    create_private(path, label).close()
    try:
        descriptor, name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".part"
        )
    except (OSError, ValueError) as exc:
        path.unlink(missing_ok=True)
        raise ConfigurationError(f"{label} {path} cannot be created ({_reason(exc)})") from exc

    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        # Also on an interrupt, so a cancelled export does not claim the path either.
        temporary.unlink(missing_ok=True)
        path.unlink(missing_ok=True)
        raise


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


def principal_file_stem(principal: str, domain: str = "") -> str:
    """A file name for an account: administrator@example.com -> administrator_example."""
    principal = principal.strip()
    if "\\" in principal:
        realm, account = principal.split("\\", 1)
    elif "@" in principal:
        account, realm = principal.split("@", 1)
    else:
        account, realm = principal, domain
        # A certificate's common name can be a host's DNS name, which already carries the
        # domain; only a name under this domain is one, so john.smith stays as it is.
        suffix = f".{domain}"
        if domain and account.casefold().endswith(suffix.casefold()):
            account = account[: -len(suffix)]
    parts = (account.rstrip("$"), realm.split(".", 1)[0])
    cleaned = (re.sub(r"[^A-Za-z0-9.-]+", "_", part).strip("._-") for part in parts)
    return "_".join(part for part in cleaned if part).casefold() or "certificate"


def output_path(
    context: ModuleRunContext,
    principal: str,
    extension: str,
    *,
    reserved: tuple[str, ...] = (),
) -> Path:
    """OUTPUT when set, else a free file in the workspace folder named after the principal.

    reserved lists suffixes of companion files, such as a request key, that must be free too.
    """
    chosen = context.values.get("OUTPUT", "").strip()
    if chosen:
        return Path(chosen).expanduser()
    stem = principal_file_stem(principal, context.domain)
    return _free_name(context.workspace.directory, stem, extension, reserved)


def named_after_issuance(
    context: ModuleRunContext, output: Path, mapping: CertificateMapping, requested: str
) -> Path:
    """Rename a default output after the identity the CA issued to, not the requested one.
    """
    issued = mapping.upn or mapping.common_name
    if not issued or context.values.get("OUTPUT", "").strip():
        return output
    stem = principal_file_stem(issued, context.domain)
    if stem == principal_file_stem(requested, context.domain):
        return output
    target = _free_name(output.parent, stem, output.suffix)
    try:
        output.rename(target)
    except OSError:
        # The certificate is already saved under the claimed name, which the run reports.
        return output
    return target


def _free_name(
    directory: Path, stem: str, extension: str, reserved: tuple[str, ...] = ()
) -> Path:
    """A free file in directory named after stem, numbered when that name is taken.

    reserved lists suffixes of companion files, such as a request key, that must be free too.
    """
    number = 1
    while True:
        name = f"{stem}{extension}" if number == 1 else f"{stem}_{number}{extension}"
        candidate = directory / name
        taken = (candidate, *(candidate.with_name(name + suffix) for suffix in reserved))
        if not any(item.exists() for item in taken):
            return candidate
        number += 1
