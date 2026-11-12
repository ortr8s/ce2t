from __future__ import annotations

from uuid import UUID

from ldap3.utils.conv import escape_bytes, escape_filter_chars

from ce2t.enumeration.normalization import sid_from_bytes, sid_value, stable_id, string_value
from ce2t.exceptions import CollectionError
from ce2t.models import DomainInfo, Principal, PrincipalType
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    BUILTIN_ADMINISTRATORS_SID,
    BUILTIN_USERS_SID,
    DOMAIN_USERS_RID,
    ENTERPRISE_DOMAIN_CONTROLLERS_SID,
    EVERYONE_SID,
    PRIVILEGED_DOMAIN_RIDS,
    WELL_KNOWN_PRINCIPAL_NAMES,
)
from ce2t.transport.interfaces import DirectoryTransport, RawDirectoryEntry


class PrincipalResolver:
    """Resolves directory principals with SID/DN caches and token expansion."""

    def __init__(self, directory: DirectoryTransport, domain: DomainInfo) -> None:
        self._directory = directory
        self._domain = domain
        self.sid_cache: dict[str, Principal] = {}
        self.dn_cache: dict[str, Principal] = {}
        self.guid_cache: dict[str, Principal] = {}
        self.collection_errors: list[str] = []

    def resolve_current(
        self, username: str, *, require_token_groups: bool = False
    ) -> tuple[Principal, tuple[str, ...]]:
        escaped = escape_filter_chars(username)
        local, _, suffix = username.partition("@")
        # AD also accepts the implicit UPN sAMAccountName@domain, which no attribute stores.
        account = escape_filter_chars(local) if suffix else escaped
        ldap_filter = (
            f"(&(objectClass=user)(userPrincipalName={escaped}))"
            if suffix and suffix.casefold() != self._domain.dns_name.casefold()
            else f"(&(objectClass=user)(|(sAMAccountName={account})(userPrincipalName={escaped})))"
        )
        entries = self._directory.search(
            self._domain.default_naming_context,
            ldap_filter,
            self._principal_attributes(),
        )
        # An explicit UPN wins over another account's implicit one, as it does at logon.
        explicit = [
            item
            for item in entries
            if string_value(item.value("userPrincipalName")).casefold() == username.casefold()
        ]
        entry = self._single(explicit or entries, "authenticated principal")
        return self._principal_from_entry(
            entry, include_token_groups=True, require_token_groups=require_token_groups
        )

    def resolve_sid(self, sid: str) -> Principal | None:
        normalized = sid.upper()
        cached = self.sid_cache.get(normalized)
        if cached is not None:
            return cached
        if normalized in WELL_KNOWN_PRINCIPAL_NAMES:
            principal = Principal(
                sid=normalized,
                name=WELL_KNOWN_PRINCIPAL_NAMES[normalized],
                distinguished_name="",
                principal_type=PrincipalType.BUILTIN,
                token_sids=frozenset({normalized}),
                privileged=normalized == BUILTIN_ADMINISTRATORS_SID,
            )
            self._cache(principal)
            return principal
        entries = self._directory.search(
            self._domain.default_naming_context,
            f"(objectSid={escape_filter_chars(normalized)})",
            self._principal_attributes(),
        )
        if not entries:
            return self._foreign_principal(normalized)
        if len(entries) != 1:
            raise CollectionError(f"Expected one principal for SID, received {len(entries)}")
        principal, errors = self._principal_from_entry(entries[0], include_token_groups=True)
        self.collection_errors.extend(errors)
        return principal

    def _foreign_principal(self, sid: str) -> Principal | None:
        """A principal of another domain cannot be read here; keep its ACEs assessable by SID."""
        domain, _, rid = sid.rpartition("-")
        if not sid.startswith("S-1-5-21-") or domain == self._domain.domain_sid.upper():
            return None  # A well-known SID, or an account deleted from this domain.
        principal = Principal(
            sid=sid,
            name="Unresolved principal of another domain",
            distinguished_name="",
            principal_type=PrincipalType.GROUP,
            token_sids=frozenset({sid}),
            privileged=rid.isdecimal() and int(rid) in PRIVILEGED_DOMAIN_RIDS,
        )
        self._cache(principal)
        return principal

    def resolve_dn(self, distinguished_name: str) -> Principal | None:
        cached = self.dn_cache.get(distinguished_name.casefold())
        if cached is not None:
            return cached
        entries = self._directory.search(
            distinguished_name,
            "(objectClass=*)",
            self._principal_attributes(),
            scope="BASE",
        )
        if not entries:
            return None
        entry = self._single(entries, "principal for DN")
        principal, errors = self._principal_from_entry(entry, include_token_groups=True)
        self.collection_errors.extend(errors)
        return principal

    def resolve_guid(self, object_guid: str) -> Principal | None:
        try:
            normalized = str(UUID(object_guid))
        except ValueError as exc:
            raise CollectionError("Principal object GUID is invalid") from exc
        cached = self.guid_cache.get(normalized)
        if cached is not None:
            return cached
        binary_filter = escape_bytes(UUID(normalized).bytes_le)
        entries = self._directory.search(
            self._domain.default_naming_context,
            f"(objectGUID={binary_filter})",
            self._principal_attributes(),
        )
        if not entries:
            return None
        entry = self._single(entries, "principal for GUID")
        principal, errors = self._principal_from_entry(entry, include_token_groups=True)
        self.collection_errors.extend(errors)
        return principal

    def resolve_many(self, sids: set[str]) -> tuple[tuple[Principal, ...], tuple[str, ...]]:
        principals: list[Principal] = []
        errors: list[str] = []
        for sid in sorted(sids):
            try:
                principal = self.resolve_sid(sid)
            except CollectionError:
                errors.append(f"Principal SID could not be resolved: {sid}")
                continue
            if principal is None:
                continue
            principals.append(principal)
        return tuple(principals), tuple(errors)

    def expand_group_membership(self, principal: Principal) -> tuple[Principal, ...]:
        groups: list[Principal] = []
        for sid in sorted(principal.group_sids):
            resolved = self.resolve_sid(sid)
            if resolved is not None:
                groups.append(resolved)
        return tuple(groups)

    def is_low_privileged(self, principal: Principal) -> bool:
        return principal.low_privileged

    def is_high_privileged(self, principal: Principal) -> bool:
        return principal.privileged

    def is_builtin_dangerous_group(self, principal: Principal) -> bool:
        return principal.sid.upper() in {
            EVERYONE_SID,
            AUTHENTICATED_USERS_SID,
            BUILTIN_USERS_SID,
            f"{self._domain.domain_sid}-{DOMAIN_USERS_RID}",
        }

    def _principal_from_entry(
        self,
        entry: RawDirectoryEntry,
        *,
        include_token_groups: bool,
        require_token_groups: bool = False,
    ) -> tuple[Principal, tuple[str, ...]]:
        sid = sid_value(entry)
        if not sid:
            raise CollectionError("Principal SID could not be normalized")
        errors: list[str] = []
        token_sids = {sid, EVERYONE_SID, AUTHENTICATED_USERS_SID}
        if include_token_groups:
            token_entry = self._single(
                self._directory.search(
                    entry.dn,
                    "(objectClass=*)",
                    ["tokenGroups"],
                    scope="BASE",
                ),
                "principal token",
            )
            if require_token_groups and not any(
                name.casefold() == "tokengroups" for name in token_entry.raw_attributes
            ):
                errors.append("The connected actor's tokenGroups attribute was not returned")
            for value in token_entry.raw_values("tokenGroups"):
                try:
                    token_sids.add(sid_from_bytes(value))
                except ValueError:
                    errors.append("A tokenGroups SID could not be normalized")
        principal_type = _principal_type(entry)
        sam_name = string_value(entry.value("sAMAccountName"))
        upn = string_value(entry.value("userPrincipalName"))
        privileged_sids = {BUILTIN_ADMINISTRATORS_SID, ENTERPRISE_DOMAIN_CONTROLLERS_SID} | {
            f"{self._domain.domain_sid}-{rid}" for rid in PRIVILEGED_DOMAIN_RIDS
        }
        guid_errors: list[str] = []
        principal = Principal(
            sid=sid,
            name=upn or sam_name or string_value(entry.value("cn")) or sid,
            distinguished_name=entry.dn,
            principal_type=principal_type,
            token_sids=frozenset(token_sids),
            privileged=bool(token_sids & privileged_sids),
            sam_account_name=sam_name,
            user_principal_name=upn,
            object_guid=stable_id(entry, guid_errors),
        )
        if guid_errors:
            errors.extend(guid_errors)
        self._cache(principal)
        return principal, tuple(errors)

    def _cache(self, principal: Principal) -> None:
        self.sid_cache[principal.sid.upper()] = principal
        if principal.distinguished_name:
            self.dn_cache[principal.distinguished_name.casefold()] = principal
        if principal.object_guid:
            self.guid_cache[principal.object_guid] = principal

    @staticmethod
    def _principal_attributes() -> list[str]:
        return [
            "cn",
            "objectSid",
            "objectGUID",
            "objectClass",
            "sAMAccountName",
            "userPrincipalName",
            "distinguishedName",
        ]

    @staticmethod
    def _single(entries: list[RawDirectoryEntry], label: str) -> RawDirectoryEntry:
        if len(entries) != 1:
            raise CollectionError(f"Expected one {label} entry, received {len(entries)}")
        return entries[0]


def _principal_type(entry: RawDirectoryEntry) -> PrincipalType:
    classes = {value.casefold() for value in _class_values(entry.value("objectClass"))}
    if "computer" in classes:
        return PrincipalType.COMPUTER
    if "group" in classes:
        return PrincipalType.GROUP
    if "user" in classes:
        return PrincipalType.USER
    return PrincipalType.UNKNOWN


def _class_values(value: object) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(string_value(item) for item in value)
    text = string_value(value)
    return (text,) if text else ()
