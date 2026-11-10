from __future__ import annotations

from collections.abc import Mapping

from ce2t.application.ca_rollback import describe_ca_record, restore_ca_record
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.options import boolean_option
from ce2t.exceptions import CE2TError, ConfigurationError, ObjectMissingError, TransportError
from ce2t.transport.ca_security import CASecurityTransport
from ce2t.transport.ldap_write import AttributeValues, Ldap3DirectoryWriter
from ce2t.workspace.store import DirectoryModification


class RollbackService:
    def __init__(
        self,
        writer_factory: type[Ldap3DirectoryWriter] = Ldap3DirectoryWriter,
        transport_factory: type[CASecurityTransport] = CASecurityTransport,
    ) -> None:
        self._writer_factory = writer_factory
        self._transport_factory = transport_factory

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None or context.connection is None:
            raise ConfigurationError("Restoring a modification needs the connected session")
        records = context.workspace.open_modifications()
        ca_records = context.workspace.open_ca_modifications()
        if not records and not ca_records:
            return ModuleResult(
                status="ok",
                messages=("No unrestored modifications are recorded.",),
            )
        messages = [
            f"{len(records) + len(ca_records)} unrestored modification(s) recorded in this "
            "workspace:"
        ]
        messages.extend(
            f"  #{record.id} {record.object_name} by {record.module_name} at "
            f"{record.created_at} ({record.state}): {describe_record(record)}"
            for record in records
        )
        messages.extend(f"  {describe_ca_record(record)}" for record in ca_records)
        if boolean_option(context.values, "DRY_RUN", default=True):
            messages.append("Set DRY_RUN false to restore them.")
            return ModuleResult(status="dry-run", messages=tuple(messages))

        if records:
            with self._writer_factory(context.connection, context.credentials) as writer:
                # Newest first: several records on one object stack, and the oldest holds the
                # values the object had before any of them was applied.
                for record in reversed(records):
                    messages.extend(restore_record(context, writer, record))
        if ca_records:
            transport = self._transport_factory()
            for ca_record in reversed(ca_records):
                messages.extend(restore_ca_record(context, transport, ca_record))
        failed = any(message.startswith("[WARNING]") for message in messages)
        return ModuleResult(status="error" if failed else "ok", messages=tuple(messages))


def restore_record(
    context: ModuleRunContext,
    writer: Ldap3DirectoryWriter,
    record: DirectoryModification,
) -> list[str]:
    """Restore original attributes or delete a created object; close the record on success."""
    created = record.operation == "create"
    context.progress(f"{'Deleting' if created else 'Restoring'} {record.object_name}")
    try:
        if created:
            writer.delete(record.distinguished_name)
        else:
            writer.replace(record.distinguished_name, record.original)
    except ObjectMissingError:
        # Only delete() raises this, so the record is a creation whose object someone
        # else already removed. Its intent is satisfied, so the record is closed.
        context.workspace.update_modification(record.id, "restored", "object was already gone")
        return [
            f"{record.object_name} is no longer in the directory; record #{record.id} "
            "closed with nothing to delete."
        ]
    except TransportError as exc:
        context.workspace.update_modification(record.id, "restore_failed", str(exc))
        return [
            f"[WARNING]: {record.object_name} could not be restored ({exc}). Record "
            f"#{record.id} holds what to undo for manual recovery: "
            f"{describe_record(record)}",
        ]
    context.workspace.update_modification(record.id, "restored")
    if created:
        return [f"{record.object_name} deleted again (record #{record.id})."]
    return [f"{record.object_name} restored to its recorded values (record #{record.id})."]


def report_restore_after_error(
    context: ModuleRunContext,
    writer: Ldap3DirectoryWriter,
    record: DirectoryModification,
) -> None:
    """Report cleanup immediately while the caller preserves its original exception."""
    try:
        messages = restore_record(context, writer, record)
    except Exception as exc:
        # Persistence can fail after the LDAP operation as well. Do not replace the
        # original request error with the cleanup error, or claim restoration succeeded.
        detail = str(exc) if isinstance(exc, CE2TError) else type(exc).__name__
        messages = [
            f"[WARNING]: Restoration of {record.object_name} could not be confirmed "
            f"({detail}). Check record #{record.id} with show rollbacks; "
            f"recorded recovery: {describe_record(record)}"
        ]
    for message in messages:
        context.progress(message)


def describe_record(record: DirectoryModification) -> str:
    """What restoring this record does, for the operator-facing listings."""
    if record.operation == "create":
        return "object created by this tool; restoring deletes it"
    return render_values(record.original)


def render_values(values: Mapping[str, AttributeValues]) -> str:
    return "; ".join(
        f"{name}={'<absent>' if value is None else ', '.join(value)}"
        for name, value in sorted(values.items())
    )
