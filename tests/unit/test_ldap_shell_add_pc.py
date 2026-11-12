from unittest.mock import Mock

import pytest
from impacket.ldap import ldaptypes
from ldap3 import BASE, MOCK_SYNC, OFFLINE_AD_2012_R2, Connection, Server
from ldap3.core.exceptions import LDAPSocketReceiveError

from ce2t.application.ldap_shell import COMPUTERS_CONTAINER_GUID, RBCD_ATTRIBUTE, LdapShell

DOMAIN_DN = "DC=example,DC=test"
CONTAINER_DN = f"OU=Workstations,{DOMAIN_DN}"
COMPUTER_DN = f"CN=LABPC01,{CONTAINER_DN}"


@pytest.fixture
def directory(monkeypatch):
    conn = Connection(
        Server("offline", use_ssl=True, get_info=OFFLINE_AD_2012_R2),
        client_strategy=MOCK_SYNC,
    )
    conn.bind()
    conn.strategy.add_entry(DOMAIN_DN, {"objectClass": ["domain"]})
    conn.strategy.add_entry(CONTAINER_DN, {"objectClass": ["organizationalUnit"]})
    search = conn.search

    def resolve_container(base, query, **kwargs):
        if base.startswith("<WKGUID="):
            assert base == f"<WKGUID={COMPUTERS_CONTAINER_GUID},{DOMAIN_DN}>"
            assert kwargs["search_scope"] == BASE
            return search(CONTAINER_DN, query, **kwargs)
        return search(base, query, **kwargs)

    monkeypatch.setattr(conn, "search", resolve_container)
    yield conn
    conn.unbind()


@pytest.mark.parametrize("name", ["LABPC01", "LABPC01$"])
def test_add_pc_creates_an_enabled_computer_in_the_redirected_container(directory, name):
    shell = LdapShell(directory, DOMAIN_DN, "test")
    output = shell.execute(f"add_pc {name}")
    assert "Created computer LABPC01$" in output
    assert COMPUTER_DN in output
    password = output.split("Generated password: ", 1)[1]
    assert len(password) >= 32
    assert any(c.islower() for c in password)
    assert any(c.isupper() for c in password)
    assert any(c.isdigit() for c in password)
    assert any(not c.isalnum() for c in password)
    directory.search(COMPUTER_DN, "(objectClass=computer)", search_scope=BASE, attributes=["*"])
    attrs = directory.response[0]["raw_attributes"]
    assert attrs["sAMAccountName"] == [b"LABPC01$"]
    assert attrs["dNSHostName"] == [b"LABPC01.example.test"]
    assert attrs["userAccountControl"] == [b"4096"]
    assert attrs["unicodePwd"] == [f'"{password}"'.encode("utf-16-le")]
    assert set(attrs["servicePrincipalName"]) == {
        b"HOST/LABPC01", b"HOST/LABPC01.example.test",
        b"RestrictedKrbHost/LABPC01", b"RestrictedKrbHost/LABPC01.example.test",
    }
    assert shell.run(lambda _: "exit", lambda _: None) == 1


def test_add_pc_generates_a_new_password_for_each_account(directory):
    shell = LdapShell(directory, DOMAIN_DN, "test")
    first = shell.execute("add_pc LABPC01").split("Generated password: ")[1]
    second = shell.execute("add_pc LABPC02").split("Generated password: ")[1]
    assert first != second


def test_existing_computer_is_not_overwritten(directory):
    directory.strategy.add_entry(
        COMPUTER_DN,
        {"objectClass": ["computer"], "sAMAccountName": ["LABPC01$"], "description": ["keep"]},
    )
    shell = LdapShell(directory, DOMAIN_DN, "test")
    output = shell.execute("add_pc LABPC01")
    assert "entryAlreadyExists" in output
    assert "Generated password:" not in output
    assert directory.strategy.entries[COMPUTER_DN]["description"] == [b"keep"]
    assert "unicodePwd" not in directory.strategy.entries[COMPUTER_DN]
    assert shell.run(lambda _: "exit", lambda _: None) == 0


@pytest.mark.parametrize(
    "name", ["'a,b'", "'a b'", "a.b", "a" * 16, "-name", "name-", "123", "$", "x$$"]
)
def test_invalid_computer_names_do_not_access_ldap(name):
    conn = Mock()
    output = LdapShell(conn, DOMAIN_DN, "test").execute(f"add_pc {name}")
    assert output.startswith("[!]")
    conn.search.assert_not_called()
    conn.add.assert_not_called()


def test_add_pc_refuses_plaintext(directory, monkeypatch):
    directory.server.ssl = False
    add = Mock()
    monkeypatch.setattr(directory, "add", add)
    output = LdapShell(directory, DOMAIN_DN, "id").execute("add_pc PC")
    assert "requires LDAPS or StartTLS" in output
    add.assert_not_called()


@pytest.mark.parametrize(
    "error", ["insufficientAccessRights", "unwillingToPerform", "constraintViolation"]
)
def test_rejected_creation_reports_failure_without_a_password(directory, monkeypatch, error):
    def reject(*args):
        directory.result = {"result": 53, "description": error}
        return False

    monkeypatch.setattr(directory, "add", reject)
    shell = LdapShell(directory, DOMAIN_DN, "id")
    output = shell.execute("add_pc LABPC01")
    assert error in output
    assert "Generated password:" not in output
    if error == "insufficientAccessRights":
        assert COMPUTER_DN in output
        assert "for id" in output
        assert "computer-creation permissions" in output
    assert shell.run(lambda _: "exit", lambda _: None) == 0


@pytest.mark.parametrize("error", [LDAPSocketReceiveError, KeyboardInterrupt])
def test_lost_add_reply_keeps_credentials_but_does_not_claim_success(directory, monkeypatch, error):
    add = directory.add

    def lost_reply(*args):
        assert add(*args)
        raise error("secret-bearing exception")

    monkeypatch.setattr(directory, "add", lost_reply)
    shell = LdapShell(directory, DOMAIN_DN, "id")
    output = shell.execute("add_pc LABPC01")
    assert "outcome is unknown" in output
    assert "Unconfirmed account: LABPC01$" in output
    assert "secret-bearing" not in output
    password = output.split("Generated password: ", 1)[1]
    assert directory.strategy.entries[COMPUTER_DN]["unicodePwd"] == [
        f'"{password}"'.encode("utf-16-le")
    ]
    assert shell.run(lambda _: "exit", lambda _: None) == 0


def test_missing_computers_container_never_falls_back_to_a_guessed_dn(directory, monkeypatch):
    directory.strategy.remove_entry(CONTAINER_DN)
    add = Mock()
    monkeypatch.setattr(directory, "add", add)
    output = LdapShell(directory, DOMAIN_DN, "id").execute("add_pc LABPC01")
    assert output.startswith("[!]")
    add.assert_not_called()


def test_created_account_can_be_resolved_by_set_rbcd(directory):
    shell = LdapShell(directory, DOMAIN_DN, "id")
    assert "Created computer LABPC01$" in shell.execute("add_pc LABPC01")
    # MOCK_SYNC does not generate objectSid; emulate the SID assigned by the DC on Add.
    sid = ldaptypes.LDAP_SID()
    sid.fromCanonical("S-1-5-21-1-2-3-1100")
    directory.strategy.entries[COMPUTER_DN]["objectSid"] = [sid.getData()]
    target = f"CN=Target,{CONTAINER_DN}"
    directory.strategy.add_entry(
        target, {"objectClass": ["computer"], "sAMAccountName": ["Target$"]}
    )
    output = shell.execute("set_rbcd Target$ LABPC01$")
    assert "may now impersonate" in output
    sd = ldaptypes.SR_SECURITY_DESCRIPTOR(
        data=directory.strategy.entries[target][RBCD_ATTRIBUTE][0]
    )
    assert sd["Dacl"].aces[0]["Ace"]["Sid"].formatCanonical() == sid.formatCanonical()
    assert shell.run(lambda _: "exit", lambda _: None) == 2


def test_add_pc_creates_the_computer_in_a_named_container(directory):
    servers = f"OU=My Servers,{DOMAIN_DN}"
    directory.strategy.add_entry(servers, {"objectClass": ["organizationalUnit"]})
    shell = LdapShell(directory, DOMAIN_DN, "test")
    output = shell.execute(f'add_pc LABPC01 "{servers}"')
    assert f"Created computer LABPC01$ at CN=LABPC01,{servers}" in output
    assert f"CN=LABPC01,{servers}" in directory.strategy.entries
    assert COMPUTER_DN not in directory.strategy.entries


@pytest.mark.parametrize("container", ["Workstations", "OU=a,,DC=example,DC=test"])
def test_add_pc_refuses_a_container_that_is_not_a_distinguished_name(directory, container):
    shell = LdapShell(directory, DOMAIN_DN, "test")
    output = shell.execute(f"add_pc LABPC01 '{container}'")
    assert "is not a distinguished name" in output
    assert shell.run(lambda _: "exit", lambda _: None) == 0


@pytest.mark.parametrize("target", ["LABPC01", "labpc01$", COMPUTER_DN])
def test_del_pc_deletes_a_computer_by_name_or_distinguished_name(directory, target):
    shell = LdapShell(directory, DOMAIN_DN, "test")
    shell.execute("add_pc LABPC01")
    # MOCK_SYNC does not derive distinguishedName; emulate the attribute AD maintains.
    directory.strategy.entries[COMPUTER_DN]["distinguishedName"] = [COMPUTER_DN.encode()]
    assert shell.execute(f"del_pc {target}") == f"Deleted computer {COMPUTER_DN}"
    assert COMPUTER_DN not in directory.strategy.entries
    assert shell.run(lambda _: "exit", lambda _: None) == 2


@pytest.mark.parametrize(
    ("attributes", "message"),
    [
        ({"objectClass": ["user"], "userAccountControl": ["512"]}, "is not a computer account"),
        ({"objectClass": ["computer"], "userAccountControl": ["532480"]}, "domain controller"),
        ({"objectClass": ["computer"]}, "domain controller or unreadable"),
    ],
)
def test_del_pc_refuses_anything_but_an_ordinary_computer(directory, attributes, message):
    directory.strategy.add_entry(COMPUTER_DN, {"sAMAccountName": ["LABPC01$"], **attributes})
    shell = LdapShell(directory, DOMAIN_DN, "test")
    output = shell.execute("del_pc LABPC01$")
    assert message in output
    assert COMPUTER_DN in directory.strategy.entries
    assert shell.run(lambda _: "exit", lambda _: None) == 0


def test_del_pc_reports_a_missing_or_rejected_deletion(directory, monkeypatch):
    shell = LdapShell(directory, DOMAIN_DN, "test")
    assert "no object matches GHOST$" in shell.execute("del_pc GHOST")
    shell.execute("add_pc LABPC01")

    def reject(dn):
        directory.result = {"result": 50, "description": "insufficientAccessRights"}
        return False

    monkeypatch.setattr(directory, "delete", reject)
    assert "Computer deletion failed: insufficientAccessRights" in shell.execute("del_pc LABPC01")

    def lost_reply(dn):
        raise LDAPSocketReceiveError("secret-bearing exception")

    monkeypatch.setattr(directory, "delete", lost_reply)
    output = shell.execute("del_pc LABPC01")
    assert "outcome is unknown" in output and "secret-bearing" not in output
    assert shell.run(lambda _: "exit", lambda _: None) == 1
