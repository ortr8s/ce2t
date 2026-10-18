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
