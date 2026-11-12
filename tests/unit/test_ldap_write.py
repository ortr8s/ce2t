from ldap3 import BASE, MOCK_SYNC, Connection, Server

from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.ldap_write import Ldap3DirectoryWriter


def test_restoration_of_absent_attributes_is_idempotent():
    connection = Connection(Server("mock"), client_strategy=MOCK_SYNC, raise_exceptions=True)
    connection.bind()
    dn = "CN=Example,DC=test"
    connection.strategy.add_entry(
        dn, {"objectClass": ["top"], "description": ["changed"], "displayName": ["temporary"]}
    )
    writer = Ldap3DirectoryWriter(
        ConnectionSettings("", "", ""), CredentialMaterial("", "")
    )
    writer._connection = connection
    try:
        for _ in range(2):
            writer.replace(dn, {"displayName": None, "description": ("original",)})
            connection.search(
                dn, "(objectClass=*)", BASE, attributes=["displayName", "description"]
            )
            attributes = connection.response[0]["raw_attributes"]
            assert not attributes.get("displayName")
            assert attributes["description"] == [b"original"]
    finally:
        writer.close()
