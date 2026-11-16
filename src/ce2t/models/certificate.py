from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Disposition(StrEnum):
    """CA response to a certificate request (certsrv CR_DISP_* values)."""

    ISSUED = "issued"
    PENDING = "pending"
    DENIED = "denied"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class EnrollmentOutcome:
    disposition: Disposition
    request_id: int = 0
    message: str = ""
    errors: tuple[str, ...] = ()
    # DER certificate; kept out of repr so it cannot reach logs or rendered results.
    certificate: bytes | None = field(default=None, repr=False)
    # pdwDisposition as the CA returned it; None when no response was read.
    code: int | None = None

    @property
    def label(self) -> str:
        """The disposition, with the CA's own code where it is not a CR_DISP_* outcome."""
        if self.disposition is Disposition.FAILED and self.code is not None:
            return f"{self.disposition.value}, CA code 0x{self.code:08X}"
        return self.disposition.value


@dataclass(frozen=True, slots=True)
class ResubmitOutcome:
    # MS-CSRA returns a CR_DISP_* value or an HRESULT in pdwDisposition, not a certificate.
    # None means no trustworthy response was received; the CA may have acted already.
    disposition: int | None = None
    errors: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PkinitResult:
    """A PKINIT exchange outcome; credential material must never appear in repr."""

    authenticated: bool
    identity: str = ""
    realm: str = ""
    ccache: bytes = field(default=b"", repr=False)
    nt_hash: str = field(default="", repr=False)
    errors: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return f"PkinitResult(authenticated={self.authenticated}, identity={self.identity!r})"
