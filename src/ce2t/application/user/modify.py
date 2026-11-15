from __future__ import annotations

import unicodedata

from ldap3.utils.conv import escape_filter_chars

from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.options import boolean_option
from ce2t.enumeration.normalization import string_value, string_values
from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.transport.interfaces import RawDirectoryEntry
from ce2t.transport.ldap_write import Ldap3DirectoryWriter

MODULE_NAME = "user/modify"
UPN_ATTRIBUTE = "userPrincipalName"


class UserModifyService:
    def __init__(
        self, writer_factory: type[Ldap3DirectoryWriter] = Ldap3DirectoryWriter,
    ) -> None:
        self._writer_factory = writer_factory

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None or context.connection is None:
            raise ConfigurationError("User modification needs the connected session")
        user = _option(context, "USER")
        upn = _option(context, "UPN")
        dry_run = boolean_option(context.values, "DRY_RUN", default=True)
        entry = _resolve_user(context, user)
        records = context.workspace.open_modifications(entry.dn)
        if records:
            identifiers = ", ".join(f"#{record.id}" for record in records)
            raise ConfigurationError(
                f"{entry.dn} holds unrestored modification(s) {identifiers}; "
                "restore them with exploit/rollback before modifying this user again"
            )
        if dry_run:
            current = string_values(entry.value(UPN_ATTRIBUTE))
            return ModuleResult(
                status="dry-run",
                messages=(
                    f"Plan for user {entry.dn}",
                    f"  Write:    {UPN_ATTRIBUTE}: {', '.join(current) or '<absent>'} -> {upn}",
                    "  Restore:  not in this run; exploit/rollback restores the recorded "
                    "previous UPN",
                    "Set DRY_RUN false to execute.",
                ),
            )

        with self._writer_factory(context.connection, context.credentials) as writer:
            # Read again over the write connection so recovery records the current value.
            current_values = writer.read(entry.dn, [UPN_ATTRIBUTE])
            current_upn = current_values.get(UPN_ATTRIBUTE)
            if current_upn == (upn,):
                return ModuleResult(
                    status="ok", messages=(f"{entry.dn} already has UPN {upn}; nothing to write.",),
                )
            original = {UPN_ATTRIBUTE: current_upn}
            applied = {UPN_ATTRIBUTE: (upn,)}
            identifier = context.workspace.record_modification(
                MODULE_NAME, entry.dn, string_value(entry.value("sAMAccountName")) or user,
                original, applied,
            )
            context.progress(f"Changing UPN on {entry.dn}; recovery record #{identifier}")
            try:
                writer.replace(entry.dn, applied)
                if writer.read(entry.dn, [UPN_ATTRIBUTE]).get(UPN_ATTRIBUTE) != (upn,):
                    raise TransportError("The directory did not return the requested UPN")
            except TransportError as exc:
                # A missing acknowledgement does not prove the server rejected the write.
                context.workspace.update_modification(identifier, "planned", str(exc))
                raise TransportError(
                    f"UPN change could not be confirmed: {exc}. Recovery record #{identifier} "
                    "is retained; inspect show rollbacks and restore with exploit/rollback"
                ) from exc
            context.workspace.update_modification(identifier, "applied")
        return ModuleResult(
            status="ok",
            messages=(
                f"{entry.dn}: {UPN_ATTRIBUTE} changed to {upn} and verified.",
                f"Previous UPN recorded under #{identifier}; restore with exploit/rollback.",
            ),
        )


def _option(context: ModuleRunContext, name: str) -> str:
    raw = context.values.get(name, "")
    value = raw.strip()
    if not value or any(unicodedata.category(character).startswith("C") for character in raw):
        raise ConfigurationError(f"{name} must be non-empty text without control characters")
    return value


def _resolve_user(context: ModuleRunContext, user: str) -> RawDirectoryEntry:
    """Resolve exactly one user in the connected domain, without requiring a scan."""
    directory = context.require_directory()
    roots = directory.search(
        "", "(objectClass=*)", ["defaultNamingContext"], scope="BASE",
    )
    base = string_value(roots[0].value("defaultNamingContext")) if len(roots) == 1 else ""
    if not base:
        raise ConfigurationError("RootDSE did not expose the domain's defaultNamingContext")
    escaped = escape_filter_chars(user)
    entries = directory.search(
        base,
        "(&(objectCategory=person)(objectClass=user)"
        f"(|(sAMAccountName={escaped})(userPrincipalName={escaped})"
        f"(distinguishedName={escaped})))",
        ["sAMAccountName", UPN_ATTRIBUTE],
    )
    if not entries:
        raise ConfigurationError(f"No user matches {user} in the connected domain")
    if len(entries) != 1:
        raise ConfigurationError(f"{user} matched multiple users; specify a distinguished name")
    if not entries[0].dn:
        raise ConfigurationError("The directory returned a user without a distinguished name")
    return entries[0]
