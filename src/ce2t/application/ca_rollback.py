from __future__ import annotations

from ce2t.exceptions import CE2TError, ConfigurationError, TransportError
from ce2t.modules.base import ModuleRunContext
from ce2t.transport.ca_security import CASecurityTarget, CASecurityTransport
from ce2t.workspace.store import CAModification


def describe_ca_record(record: CAModification) -> str:
    return (
        f"CA#{record.id} {record.ca_name} on {record.ca_host} ({record.state}): "
        f"restore original CA security for {record.actor_sid}; "
        "block if the current descriptor differs from the recorded write"
        + (f"; detail: {record.detail}" if record.detail else "")
    )


def restore_ca_record(
    context: ModuleRunContext, transport: CASecurityTransport, record: CAModification,
) -> list[str]:
    target = CASecurityTarget(record.domain, record.ca_name, record.ca_host, record.address)
    context.progress(f"Checking CA#{record.id} before restoring {record.ca_name}")
    try:
        if context.credentials is None:
            raise ConfigurationError("Restoring CA security needs connected credentials")
        if context.domain.casefold() != record.domain.casefold():
            raise ConfigurationError("Connected domain differs from the recorded CA domain")
        current = transport.read(target, context.credentials)
        if current == record.original:
            detail = "Original CA security already present; no write needed"
        elif current != record.applied:
            raise TransportError("CA security changed since the recorded write; rollback blocked")
        else:
            # The worker repeats the comparison immediately before SetCASecurity.
            # This narrows but cannot eliminate the race: MS-CSRA has no atomic CAS.
            try:
                restored = transport.write(
                    target, context.credentials, expected=record.applied, security=record.original,
                )
            except TransportError:
                # Lost acknowledgement is reconciled by a fresh read, never by retrying a write.
                if transport.read(target, context.credentials) != record.original:
                    raise
            else:
                if restored != record.original:
                    raise TransportError("Restored CA security could not be verified")
            detail = "Original CA security verified"
        context.workspace.update_ca_modification(record.id, "restored", detail)
        return [f"CA#{record.id} {record.ca_name}: {detail}."]
    except CE2TError as exc:
        message = (
            f"[WARNING]: CA#{record.id} {record.ca_name}: restoration unconfirmed ({exc}). "
            "Record remains open; inspect show rollbacks before retrying."
        )
        try:
            context.workspace.update_ca_modification(record.id, "restore_failed", str(exc))
        except CE2TError:
            message += " Updating the recovery record also failed."
        return [message]
    except BaseException:
        context.progress(
            f"[WARNING]: CA#{record.id} restoration interrupted; record remains open. "
            "Check show rollbacks and retry exploit/rollback to reconcile the CA state."
        )
        raise
