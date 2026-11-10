from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from ce2t.application.contract import ModuleRunContext
from ce2t.exceptions import CE2TError, TransportError
from ce2t.workspace.store import CAModification


def apply_ca_change(
    context: ModuleRunContext, record: CAModification, *,
    read: Callable[[], bytes], write: Callable[[], bytes],
    matches: Callable[[bytes, bytes], bool],
) -> CAModification:
    subject = "security" if record.operation == "GRANT_OFFICER" else "templates"
    value_name = "descriptor" if record.operation == "GRANT_OFFICER" else "template list"
    try:
        context.progress(f"Applying {record.operation} on {record.ca_name} (CA#{record.id})")
        detail = ""
        try:
            observed = write()
        except TransportError as write_error:
            try:
                observed = read()
            except TransportError as read_error:
                raise TransportError(
                    f"{write_error}; fresh CA {subject} read failed ({read_error})"
                ) from write_error
            if not matches(observed, record.applied):
                state = (
                    f"original {value_name} is currently present"
                    if matches(observed, record.original)
                    else f"{value_name} differs from both recorded states"
                )
                raise TransportError(f"{write_error}; {state}") from write_error
            detail = (
                f"Write acknowledgement unavailable ({write_error}); "
                "change verified by a fresh read without retrying the write"
            )
        if not matches(observed, record.applied):
            raise TransportError(f"CA {subject} read-back differs from the planned change")
        context.workspace.update_ca_modification(record.id, "applied", detail)
    except BaseException as exc:
        # Include interruptions and persistence failures after a successful RPC.
        # A timeout can leave an in-flight server write, so even an observation of
        # the original value is kept open for deliberate recovery.
        error = str(exc) if isinstance(exc, CE2TError) else type(exc).__name__
        message = (
            f"CA#{record.id} {record.ca_name}: {record.operation} outcome unconfirmed ({error}). "
            "Record remains open; inspect show rollbacks and use exploit/rollback "
            "to reconcile or restore the CA property."
        )
        try:
            context.workspace.update_ca_modification(record.id, "planned", error)
        except Exception:
            message += " Updating the recovery record also failed."
        context.progress(f"[WARNING]: {message}")
        if isinstance(exc, CE2TError):
            raise type(exc)(message) from exc
        raise
    return replace(record, state="applied", detail=detail)
