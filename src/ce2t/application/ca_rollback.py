from __future__ import annotations

from collections.abc import Callable
from functools import partial
from operator import eq

from ce2t.application.contract import ModuleRunContext
from ce2t.codecs.ca_templates import parse_templates, same_templates
from ce2t.exceptions import CE2TError, ConfigurationError, TransportError
from ce2t.transport.ca_security import CASecurityTarget, CASecurityTransport
from ce2t.workspace.store import CAModification


def describe_ca_record(record: CAModification) -> str:
    if record.operation == "PUBLISH_TEMPLATE":
        names = ", ".join(name for name, _ in parse_templates(record.original)) or "<empty>"
        return (
            f"CA#{record.id} {record.ca_name} on {record.ca_host} ({record.state}): "
            f"restore original published templates: {names}; block if the live list changed"
            + (f"; detail: {record.detail}" if record.detail else "")
        )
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
            raise ConfigurationError("Restoring CA properties needs connected credentials")
        if context.domain.casefold() != record.domain.casefold():
            raise ConfigurationError("Connected domain differs from the recorded CA domain")
        matches: Callable[[bytes, bytes], bool]
        if record.operation == "PUBLISH_TEMPLATE":
            subject = "templates"
            read = partial(transport.read_templates, target, context.credentials)
            write = partial(
                transport.write_templates, target, context.credentials,
                expected=record.applied, templates=record.original,
            )
            matches = same_templates
        elif record.operation == "GRANT_OFFICER":
            subject = "security"
            read = partial(transport.read, target, context.credentials)
            write = partial(
                transport.write, target, context.credentials,
                expected=record.applied, security=record.original,
            )
            matches = eq
        else:
            raise ConfigurationError(f"Unknown CA operation: {record.operation}")
        current = read()
        if matches(current, record.original):
            detail = f"Original CA {subject} already present; no write needed"
        elif not matches(current, record.applied):
            raise TransportError(
                f"CA {subject} changed since the recorded write; rollback blocked"
            )
        else:
            # The worker repeats the comparison immediately before the property write.
            # This narrows but cannot eliminate the race: MS-CSRA has no atomic CAS.
            try:
                restored = write()
            except TransportError:
                # Lost acknowledgement is reconciled by a fresh read, never by retrying a write.
                if not matches(read(), record.original):
                    raise
            else:
                if not matches(restored, record.original):
                    raise TransportError(f"Restored CA {subject} could not be verified")
            detail = f"Original CA {subject} verified"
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
