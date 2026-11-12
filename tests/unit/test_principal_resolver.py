import pytest

from ce2t.enumeration.principal_resolver import PrincipalResolver
from ce2t.exceptions import CollectionError
from ce2t.models import DomainInfo, PrincipalType
from ce2t.transport.interfaces import RawDirectoryEntry

DOMAIN_SID = "S-1-5-21-111-222-333"
DOMAIN_USERS_SID = f"{DOMAIN_SID}-513"
DOMAIN_ADMINS_SID = f"{DOMAIN_SID}-512"
USER_DN = "CN=Operator,CN=Users,DC=example,DC=test"


def _sid_bytes(*subauthorities: int) -> bytes:
    return (
        bytes((1, len(subauthorities)))
        + (5).to_bytes(6, "big")
        + b"".join(value.to_bytes(4, "little") for value in subauthorities)
    )


class PrincipalDirectory:
    connected = True
    security_summary = "fixture"

    def __init__(self, token_group_sid: str = DOMAIN_USERS_SID) -> None:
        self.token_group_sid = token_group_sid
        self.sid_searches = 0
        self.username = "operator@example.test"
        self.sid = f"{DOMAIN_SID}-1105"
        self.login_filters: list[str] = []

    def connect(self) -> None:
        pass

    def close(self) -> None:
        pass

    def search(
        self,
        base,
        ldap_filter,
        attributes,
        *,
        scope="SUBTREE",
        security_descriptor_flags=None,
    ):
        if base == USER_DN:
            rid = int(self.token_group_sid.rsplit("-", 1)[1])
            return [
                RawDirectoryEntry(
                    USER_DN,
                    {},
                    {"tokenGroups": [_sid_bytes(21, 111, 222, 333, rid)]},
                )
            ]
        if base.startswith("CN=Group-"):
            return [RawDirectoryEntry(base, {}, {"tokenGroups": []})]
        if "userPrincipalName=" in ldap_filter:
            self.login_filters.append(ldap_filter)
            return [
                RawDirectoryEntry(
                    USER_DN,
                    {
                        "objectSid": self.sid,
                        "objectClass": ["top", "person", "user"],
                        "sAMAccountName": self.username.split("@")[0],
                        "userPrincipalName": self.username,
                    },
                    {"objectGUID": [bytes(range(16))]},
                )
            ]
        if ldap_filter.startswith("(objectSid="):
            self.sid_searches += 1
            sid = ldap_filter.removeprefix("(objectSid=").removesuffix(")")
            return [
                RawDirectoryEntry(
                    f"CN=Group-{sid.rsplit('-', 1)[1]},CN=Users,DC=example,DC=test",
                    {
                        "objectSid": sid,
                        "objectClass": ["top", "group"],
                        "sAMAccountName": f"group-{sid.rsplit('-', 1)[1]}",
                    },
                    {"objectGUID": [bytes(range(16, 32))]},
                )
            ]
        raise AssertionError(f"Unexpected search: {base} {ldap_filter}")


def _domain() -> DomainInfo:
    return DomainInfo(
        dns_name="example.test",
        default_naming_context="DC=example,DC=test",
        configuration_naming_context="CN=Configuration,DC=example,DC=test",
        domain_sid=DOMAIN_SID,
        source_dc="DC01.example.test",
    )


def test_current_principal_token_is_expanded_and_resolutions_are_cached() -> None:
    directory = PrincipalDirectory()
    resolver = PrincipalResolver(directory, _domain())

    principal, errors = resolver.resolve_current("operator@example.test")
    first = resolver.resolve_sid(DOMAIN_USERS_SID)
    second = resolver.resolve_sid(DOMAIN_USERS_SID.lower())
    by_guid = resolver.resolve_guid(principal.object_guid)
    groups = resolver.expand_group_membership(principal)

    assert errors == ()
    assert principal.principal_type is PrincipalType.USER
    assert DOMAIN_USERS_SID in principal.group_sids
    assert principal.low_privileged
    assert not principal.privileged
    assert first is second
    assert by_guid is principal
    assert first is not None and first.principal_type is PrincipalType.GROUP
    assert {group.sid for group in groups} >= {
        DOMAIN_USERS_SID,
        "S-1-1-0",
        "S-1-5-11",
    }
    assert directory.sid_searches == 1


def test_privileged_group_in_token_marks_current_principal_privileged() -> None:
    resolver = PrincipalResolver(PrincipalDirectory(DOMAIN_ADMINS_SID), _domain())

    principal, _ = resolver.resolve_current("operator@example.test")

    assert principal.privileged
    assert not principal.low_privileged


class AccountDirectory(PrincipalDirectory):
    """Accounts as (sAMAccountName, userPrincipalName); an empty UPN is an unset attribute."""

    def __init__(self, *accounts: tuple[str, str]) -> None:
        super().__init__()
        self.accounts = accounts

    def search(self, base, ldap_filter, attributes, *, scope="SUBTREE", **kwargs):
        if scope == "BASE":
            return [RawDirectoryEntry(base, {}, {"tokenGroups": []})]
        self.login_filters.append(ldap_filter)
        return [
            RawDirectoryEntry(
                f"CN={sam},CN=Users,DC=example,DC=test",
                {
                    "objectSid": f"{DOMAIN_SID}-{1200 + index}",
                    "objectClass": ["top", "person", "user"],
                    "sAMAccountName": sam,
                    **({"userPrincipalName": upn} if upn else {}),
                },
                {"objectGUID": [bytes([index]) * 16]},
            )
            for index, (sam, upn) in enumerate(self.accounts)
            if f"(sAMAccountName={sam})" in ldap_filter
            or (upn and f"(userPrincipalName={upn})" in ldap_filter)
        ]


def test_implicit_upn_resolves_an_account_without_the_attribute() -> None:
    resolver = PrincipalResolver(AccountDirectory(("administrator", "")), _domain())

    principal, _ = resolver.resolve_current("administrator@EXAMPLE.test")

    assert principal.sam_account_name == "administrator"


def test_explicit_upn_wins_over_another_accounts_implicit_upn() -> None:
    directory = AccountDirectory(("bob", ""), ("robert", "bob@example.test"))

    principal, _ = PrincipalResolver(directory, _domain()).resolve_current("bob@example.test")

    assert principal.sam_account_name == "robert"


def test_upn_of_another_suffix_never_matches_by_account_name() -> None:
    directory = AccountDirectory(("bob", ""))

    with pytest.raises(CollectionError, match="received 0"):
        PrincipalResolver(directory, _domain()).resolve_current("bob@corp.example")
    assert "sAMAccountName" not in directory.login_filters[-1]


@pytest.mark.parametrize("rid", [498, 500, 502, 516, 521])
def test_domain_controller_and_builtin_admin_identities_are_privileged(rid: int) -> None:
    resolver = PrincipalResolver(PrincipalDirectory(f"{DOMAIN_SID}-{rid}"), _domain())

    principal, _ = resolver.resolve_current("operator@example.test")

    assert principal.privileged


class UnresolvableDirectory(PrincipalDirectory):
    def search(self, base, ldap_filter, attributes, **kwargs):
        if ldap_filter.startswith("(objectSid="):
            return []
        return super().search(base, ldap_filter, attributes, **kwargs)


@pytest.mark.parametrize(
    ("sid", "low_privileged"),
    [("S-1-5-21-9-9-9-513", True), ("S-1-5-21-9-9-9-519", False)],
)
def test_principal_of_another_domain_stays_assessable_by_sid(sid, low_privileged) -> None:
    resolver = PrincipalResolver(UnresolvableDirectory(), _domain())

    principal = resolver.resolve_sid(sid)

    assert principal is not None and principal.sid == sid
    assert principal.token_sids == frozenset({sid})
    assert principal.low_privileged is low_privileged
    assert resolver.resolve_sid(sid.lower()) is principal


@pytest.mark.parametrize("sid", [f"{DOMAIN_SID}-4711", "S-1-5-9", "S-1-5-32-9999"])
def test_deleted_or_well_known_sids_remain_unresolved(sid: str) -> None:
    assert PrincipalResolver(UnresolvableDirectory(), _domain()).resolve_sid(sid) is None
