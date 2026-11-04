from __future__ import annotations

from collections.abc import Mapping

from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.modules.base import ModuleResult, ModuleRunContext
from ce2t.transport.ldap_write import AttributeValues, Ldap3DirectoryWriter
from ce2t.workspace.store import DirectoryModification

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})


class RollbackService:
    def __init__(
        self, writer_factory: type[Ldap3DirectoryWriter] = Ldap3DirectoryWriter
    ) -> None:
        self._writer_factory = writer_factory

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None or context.connection is None:
            raise ConfigurationError("Restoring a modification needs the connected session")
        records = context.workspace.open_modifications()
        if not records:
            return ModuleResult(
                status="ok",
                messages=("No unrestored directory modifications are recorded.",),
            )
        messages = [
            f"{len(records)} unrestored directory modification(s) recorded in this workspace:"
        ]
        messages.extend(
            f"  #{record.id} {record.object_name} by {record.module_name} at "
            f"{record.created_at} ({record.state}): {render_values(record.original)}"
            for record in records
        )
        if _flag(context.values, "DRY_RUN", default=True):
            messages.append("Set DRY_RUN false to restore them.")
            return ModuleResult(status="dry-run", messages=tuple(messages))

        with self._writer_factory(context.connection, context.credentials) as writer:
            # Newest first: several records on one object stack, and the oldest holds the
            # values the object had before any of them was applied.
            for record in reversed(records):
                messages.extend(restore_record(context, writer, record))
        failed = any(message.startswith("[WARNING]") for message in messages)
        return ModuleResult(status="error" if failed else "ok", messages=tuple(messages))


def restore_record(
    context: ModuleRunContext,
    writer: Ldap3DirectoryWriter,
    record: DirectoryModification,
) -> list[str]:
    """Write one record's original values back, and close or keep the record accordingly."""
    context.progress(f"Restoring {record.object_name}")
    try:
        writer.replace(record.distinguished_name, record.original)
    except TransportError as exc:
        context.workspace.update_modification(record.id, "restore_failed", str(exc))
        return [
            f"[WARNING]: {record.object_name} could not be restored ({exc}). Record "
            f"#{record.id} holds the original values for manual recovery: "
            f"{render_values(record.original)}",
        ]
    context.workspace.update_modification(record.id, "restored")
    return [f"{record.object_name} restored to its recorded values (record #{record.id})."]


def render_values(values: Mapping[str, AttributeValues]) -> str:
    return "; ".join(
        f"{name}={'<absent>' if value is None else ', '.join(value)}"
        for name, value in sorted(values.items())
    )


def _flag(values: Mapping[str, str], name: str, *, default: bool) -> bool:
    raw = values.get(name, "").strip().casefold()
    if not raw:
        return default
    if raw in TRUE_VALUES:
        return True
    if raw in FALSE_VALUES:
        return False
    raise ConfigurationError(f"{name} must be true or false")
