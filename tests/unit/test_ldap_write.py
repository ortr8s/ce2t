from uuid import UUID

import pytest
from ldap3 import BASE, MOCK_SYNC, Connection, Server

from ce2t.exceptions import ObjectMissingError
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


def test_the_object_guid_is_read_in_the_form_a_guid_dn_takes():
    connection = Connection(Server("mock"), client_strategy=MOCK_SYNC, raise_exceptions=True)
    connection.bind()
    guid = UUID("77777777-2222-3333-4444-555555555555")
    connection.strategy.add_entry(
        "CN=Example,DC=test", {"objectClass": ["top"], "objectGUID": [guid.bytes_le]}
    )
    writer = Ldap3DirectoryWriter(
        ConnectionSettings("", "", ""), CredentialMaterial("", "")
    )
    writer._connection = connection
    try:
        assert writer.object_guid("CN=Example,DC=test") == str(guid)
        with pytest.raises(ObjectMissingError):
            writer.object_guid("CN=Absent,DC=test")
    finally:
        writer.close()
