from __future__ import annotations

import re
from unittest.mock import Mock

import pytest
from impacket.ldap import ldaptypes
from ldap3 import (
    MOCK_SYNC,
    MODIFY_ADD,
    MODIFY_DELETE,
    MODIFY_REPLACE,
    OFFLINE_AD_2012_R2,
    Connection,
    Server,
)
from ldap3.core.exceptions import LDAPSocketReceiveError

from ce2t.application.ldap_shell import RBCD_ATTRIBUTE, RBCD_MASK, LdapShell, _rbcd_descriptor

BASE = "DC=lab,DC=com"
JOHN_DN = "CN=John,CN=Users,DC=lab,DC=com"
DC_DN = "CN=DC01,OU=Domain Controllers,DC=lab,DC=com"
GROUP_DN = "CN=Helpdesk,CN=Users,DC=lab,DC=com"
EVIL_SID = "S-1-5-21-1-2-3-1105"


def _bytes(text: str) -> list[bytes]:
    return [text.encode("utf-8")]


def _sid_bytes(sid: str) -> bytes:
    value = ldaptypes.LDAP_SID()
    value.fromCanonical(sid)
    return value.getData()


class FakeConn:
    """A minimal ldap3-shaped connection: resolves by sAMAccountName or DN, records modifies."""

    def __init__(self, objects: list[tuple[str, str, dict[str, list[bytes]]]]) -> None:
        self._by_sam: dict[str, dict] = {}
        self._by_dn: dict[str, dict] = {}
        for sam, dn, attrs in objects:
            entry = {"dn": dn, "raw_attributes": attrs, "type": "searchResEntry"}
            self._by_sam[sam.lower()] = entry
            self._by_dn[dn.lower()] = entry
        self.response: list[dict] = []
        self.result: dict = {"result": 0, "description": "success"}
        self.modifies: list[tuple[str, dict]] = []
        self.fail_modify: str | None = None

    def search(self, base, filter_, attributes=None, **kwargs) -> bool:
        match = re.search(r"\((sAMAccountName|distinguishedName)=([^)]*)\)", filter_)
        self.response = []
        if match is None:
            self.result = {"result": 87, "description": "filterError"}
            return False
        table = self._by_sam if match.group(1) == "sAMAccountName" else self._by_dn
        entry = table.get(match.group(2).lower())
        self.response = [entry] if entry is not None else []
        self.result = {"result": 0, "description": "success"}
        return bool(self.response)

    def modify(self, dn, changes) -> bool:
        self.modifies.append((dn, changes))
        if self.fail_modify:
            self.result = {"description": self.fail_modify}
            return False
        self.result = {"description": "success"}
        return True


def _script(lines: list[str]):
    pending = iter(lines)

    def read(_prompt: str) -> str:
        try:
            return next(pending)
        except StopIteration:
            raise EOFError from None

    return read


@pytest.mark.parametrize(
    ("command", "attribute"),
    [
        ("set_upn john admin@lab.com", "userPrincipalName"),
        ("set_spn john HOST/evil", "servicePrincipalName"),
        ("set_samaccountname john DC01$", "sAMAccountName"),
        ("set_dns john evil.lab.com", "dNSHostName"),
    ],
)
def test_attribute_setters_replace_and_report_the_previous_value(command, attribute):
    conn = FakeConn([("john", JOHN_DN, {attribute: _bytes("old-value")})])
    shell = LdapShell(conn, BASE, "u:LAB\\john")

    out = shell.execute(command)

    target = command.rsplit(" ", 1)[1]
    assert conn.modifies == [(JOHN_DN, {attribute: [(MODIFY_REPLACE, [target])]})]
    assert f"old-value -> {target}" in out


def test_absent_attribute_is_reported_before_it_is_set():
    conn = FakeConn([("john", JOHN_DN, {})])
    out = LdapShell(conn, BASE, "id").execute("set_upn john admin@lab.com")
    assert "<absent> -> admin@lab.com" in out


def test_change_password_writes_the_quoted_utf16_unicode_pwd():
    conn = FakeConn([("john", JOHN_DN, {})])
    out = LdapShell(conn, BASE, "id").execute("change_password john 'S3cret pass!'")

    dn, changes = conn.modifies[0]
    assert dn == JOHN_DN
    assert changes["unicodePwd"] == [(MODIFY_REPLACE, ['"S3cret pass!"'.encode("utf-16-le")])]
    assert "password reset" in out


def test_set_rbcd_writes_a_descriptor_granting_the_attacker():
    conn = FakeConn(
        [
            ("dc01$", DC_DN, {}),
            ("evil", "CN=Evil,CN=Users,DC=lab,DC=com", {"objectSid": [_sid_bytes(EVIL_SID)]}),
        ]
    )
    out = LdapShell(conn, BASE, "id").execute("set_rbcd dc01$ evil")

    dn, changes = conn.modifies[0]
    assert dn == DC_DN
    operation, values = changes[RBCD_ATTRIBUTE][0]
    assert operation == MODIFY_ADD
    descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=values[0])
    ace = descriptor["Dacl"].aces[0]
    assert ace["Ace"]["Sid"].formatCanonical() == EVIL_SID
    assert ace["Ace"]["Mask"]["Mask"] == RBCD_MASK
    assert EVIL_SID in out


def test_clear_rbcd_deletes_only_when_present():
    present = FakeConn([("dc01$", DC_DN, {RBCD_ATTRIBUTE: [b"\x01\x00"]})])
    LdapShell(present, BASE, "id").execute("clear_rbcd dc01$")
    assert present.modifies == [(DC_DN, {RBCD_ATTRIBUTE: [(MODIFY_DELETE, [b"\x01\x00"])]})]

    absent = FakeConn([("dc01$", DC_DN, {})])
    out = LdapShell(absent, BASE, "id").execute("clear_rbcd dc01$")
    assert absent.modifies == []
    assert "already absent" in out


def test_group_membership_is_added_and_removed_by_member_dn():
    objects = [("john", JOHN_DN, {}), ("helpdesk", GROUP_DN, {})]
    added = FakeConn(objects)
    LdapShell(added, BASE, "id").execute("add_to_group john helpdesk")
    assert added.modifies == [(GROUP_DN, {"member": [(MODIFY_ADD, [JOHN_DN])]})]

    removed = FakeConn(objects)
    LdapShell(removed, BASE, "id").execute("del_from_group john helpdesk")
    assert removed.modifies == [(GROUP_DN, {"member": [(MODIFY_DELETE, [JOHN_DN])]})]


def test_a_group_name_with_spaces_is_resolved_when_quoted():
    group_dn = "CN=Domain Admins,CN=Users,DC=lab,DC=com"
    conn = FakeConn([("john", JOHN_DN, {}), ("domain admins", group_dn, {})])
    LdapShell(conn, BASE, "id").execute('add_to_group john "domain admins"')
    assert conn.modifies == [(group_dn, {"member": [(MODIFY_ADD, [JOHN_DN])]})]


def test_unknown_command_and_wrong_arity_do_not_write():
    conn = FakeConn([("john", JOHN_DN, {})])
    shell = LdapShell(conn, BASE, "id")
    assert "Unknown command 'frob'" in shell.execute("frob john")
    assert shell.execute("set_upn only-one") == "Usage: set_upn <target> <upn>"
    assert conn.modifies == []


def test_a_missing_target_is_reported_without_writing():
    conn = FakeConn([])
    out = LdapShell(conn, BASE, "id").execute("set_upn ghost x@lab.com")
    assert "no object matches ghost" in out
    assert conn.modifies == []


def test_a_rejected_modify_surfaces_the_ldap_reason():
    conn = FakeConn([("john", JOHN_DN, {})])
    conn.fail_modify = "insufficientAccessRights"
    out = LdapShell(conn, BASE, "id").execute("set_upn john admin@lab.com")
    assert "insufficientAccessRights" in out


def test_run_counts_writes_prints_the_banner_and_stops_on_exit():
    conn = FakeConn([("john", JOHN_DN, {"userPrincipalName": _bytes("john@lab.com")})])
    lines: list[str] = []
    written = LdapShell(conn, BASE, "u:LAB\\john").run(
        _script(["set_upn john admin@lab.com", "", "exit", "set_dns john never"]),
        lines.append,
    )
    assert written == 1
    assert any("LDAP shell as u:LAB\\john" in line for line in lines)
    # The command after 'exit' is never reached.
    assert conn.modifies == [
        (JOHN_DN, {"userPrincipalName": [(MODIFY_REPLACE, ["admin@lab.com"])]})
    ]


def test_run_stops_at_end_of_input_without_an_explicit_exit():
    conn = FakeConn([("john", JOHN_DN, {})])
    written = LdapShell(conn, BASE, "id").run(_script(["change_password john pw"]), lambda _: None)
    assert written == 1


def test_set_rbcd_refuses_existing_configuration_without_writing():
    conn = FakeConn([("dc01$", DC_DN, {RBCD_ATTRIBUTE: [b"existing descriptor"]})])
    out = LdapShell(conn, BASE, "id").execute("set_rbcd dc01$ evil")
    assert "refusing to overwrite" in out
    assert conn.modifies == []


def test_clear_rbcd_reports_the_original_descriptor():
    conn = FakeConn([("dc01$", DC_DN, {RBCD_ATTRIBUTE: [b"\x01\x00"]})])
    out = LdapShell(conn, BASE, "id").execute("clear_rbcd dc01$")
    assert "previous descriptor (hex): 0100" in out


@pytest.mark.parametrize("command", ["set_rbcd dc01$ evil", "clear_rbcd dc01$"])
def test_rbcd_preserves_a_concurrent_change(monkeypatch, command):
    conn = Connection(
        Server("offline", get_info=OFFLINE_AD_2012_R2), client_strategy=MOCK_SYNC
    )
    conn.bind()
    conn.strategy.add_entry(BASE, {"objectClass": ["domain"]})
    conn.strategy.add_entry(DC_DN, {"objectClass": ["computer"], "sAMAccountName": ["dc01$"]})
    conn.strategy.add_entry(
        f"CN=Evil,{BASE}",
        {"objectClass": ["user"], "sAMAccountName": ["evil"], "objectSid": [_sid_bytes(EVIL_SID)]},
    )
    if command.startswith("clear"):
        conn.modify(DC_DN, {RBCD_ATTRIBUTE: [(MODIFY_ADD, [_rbcd_descriptor(EVIL_SID)])]})
    concurrent = _rbcd_descriptor("S-1-5-21-1-2-3-1200")
    modify = conn.modify

    def race(dn, changes):
        assert modify(dn, {RBCD_ATTRIBUTE: [(MODIFY_REPLACE, [concurrent])]})
        return modify(dn, changes)

    monkeypatch.setattr(conn, "modify", race)
    output: list[str] = []
    written = LdapShell(conn, BASE, "id").run(_script([command, "exit"]), output.append)
    assert written == 0
    assert output[-1].startswith("[!]")
    conn.search(BASE, "(sAMAccountName=dc01$)", attributes=[RBCD_ATTRIBUTE])
    assert conn.response[0]["raw_attributes"][RBCD_ATTRIBUTE] == [concurrent]
    conn.unbind()


def test_missing_target_with_real_ldap3_empty_search():
    conn = Connection(Server("offline"), client_strategy=MOCK_SYNC, check_names=False)
    conn.bind()
    conn.strategy.add_entry(BASE, {"objectClass": ["domain"]})
    out = LdapShell(conn, BASE, "id").execute("set_upn ghost x@lab.com")
    assert out == "[!] no object matches ghost"
    conn.unbind()


def test_search_error_does_not_use_partial_results():
    conn = FakeConn([("john", JOHN_DN, {})])
    conn.response = list(conn._by_sam.values())
    conn.result = {"result": 4, "description": "sizeLimitExceeded"}
    conn.search = Mock(return_value=True)
    out = LdapShell(conn, BASE, "id").execute("set_upn john x@lab.com")
    assert "sizeLimitExceeded" in out
    assert conn.modifies == []


@pytest.mark.parametrize("operation", ["search", "modify"])
@pytest.mark.parametrize("error_type", [LDAPSocketReceiveError, OSError])
def test_disconnect_does_not_crash_shell_or_expose_exception(operation, error_type):
    conn = FakeConn([("john", JOHN_DN, {})])
    setattr(conn, operation, Mock(side_effect=error_type("secret-bearing exception")))
    lines: list[str] = []
    written = LdapShell(conn, BASE, "id").run(
        _script(["change_password john secret-password", "help", "exit"]), lines.append
    )
    output = "\n".join(lines)
    assert written == 0
    assert "Commands:" in output  # Still accepts commands after the failed operation.
    assert "secret" not in output
    if operation == "modify":
        assert "outcome is unknown" in output
    else:
        assert "LDAP search failed" in output
