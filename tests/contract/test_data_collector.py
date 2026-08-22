from __future__ import annotations

from ce2t.enumeration.data_collector import DataCollector
from ce2t.models import AccessControlEntry, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
)
from ce2t.transport.interfaces import RawDirectoryEntry


class FakeDirectory:
    connected = True
    security_summary = "fixture"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int | None]] = []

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
        self.calls.append((base, ldap_filter, security_descriptor_flags))
        if base == "":
            return [
                RawDirectoryEntry(
                    dn="",
                    attributes={
                        "defaultNamingContext": "DC=example,DC=test",
                        "configurationNamingContext": "CN=Configuration,DC=example,DC=test",
                        "rootDomainNamingContext": "DC=example,DC=test",
                        "dnsHostName": "DC01.example.test",
                    },
                    raw_attributes={},
                )
            ]
        if scope == "BASE" and base == "DC=example,DC=test":
            return [
                RawDirectoryEntry(
                    dn=base,
                    attributes={"objectSid": "S-1-5-21-111-222-333"},
                    raw_attributes={},
                )
            ]
        if scope == "BASE" and base.startswith("CN=Operator,"):
            return [
                RawDirectoryEntry(
                    dn=base,
                    attributes={},
                    raw_attributes={"tokenGroups": []},
                )
            ]
        if "userPrincipalName=" in ldap_filter:
            return [
                RawDirectoryEntry(
                    dn="CN=Operator,CN=Users,DC=example,DC=test",
                    attributes={
                        "objectSid": "S-1-5-21-111-222-333-1105",
                        "objectClass": ["top", "person", "user"],
                        "sAMAccountName": "operator",
                        "userPrincipalName": "operator@example.test",
                    },
                    raw_attributes={"objectGUID": [bytes(range(32, 48))]},
                )
            ]
        if "CN=Enrollment Services" in base:
            return [
                RawDirectoryEntry(
                    dn=(
                        "CN=EXAMPLE,CN=Enrollment Services,CN=Public Key Services,CN=Services,"
                        "CN=Configuration,DC=example,DC=test"
                    ),
                    attributes={
                        "cn": "EXAMPLE",
                        "dNSHostName": "CA01.example.test",
                        "certificateTemplates": ["ESC1"],
                        "msPKI-Enrollment-Servers": [
                            "120https://ca01.example.test/TEST-CA_CES_Kerberos/service.svc/CES"
                        ],
                    },
                    raw_attributes={
                        "objectGUID": [bytes(range(16))],
                        "nTSecurityDescriptor": [b"fixture"],
                    },
                )
            ]
        if "CN=Certificate Templates" in base:
            return [
                RawDirectoryEntry(
                    dn=(
                        "CN=ESC1,CN=Certificate Templates,CN=Public Key Services,CN=Services,"
                        "CN=Configuration,DC=example,DC=test"
                    ),
                    attributes={
                        "cn": "ESC1",
                        "displayName": "ESC1",
                        "msPKI-Template-Schema-Version": 2,
                        "pKIExtendedKeyUsage": ["1.3.6.1.5.5.7.3.2"],
                        "msPKI-Certificate-Name-Flag": 1,
                        "msPKI-Enrollment-Flag": 0,
                        "msPKI-RA-Signature": 0,
                    },
                    raw_attributes={
                        "objectGUID": [bytes(range(16, 32))],
                        "nTSecurityDescriptor": [b"fixture"],
                    },
                )
            ]
        raise AssertionError(f"Unexpected search: {base} {ldap_filter}")


def test_collector_maps_raw_entries_and_publication(monkeypatch) -> None:
    directory = FakeDirectory()
    descriptor = SecurityDescriptor(
        owner_sid="S-1-5-32-544",
        dacl=(
            AccessControlEntry(
                principal_sid="S-1-5-11",
                access_mask=ADS_RIGHT_DS_CONTROL_ACCESS,
                allow=True,
                object_type=CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
            ),
        ),
    )
    monkeypatch.setattr(
        "ce2t.enumeration.certificate_services.parse_security_descriptor",
        lambda _: descriptor,
    )

    snapshot = DataCollector(directory, "example.test", "operator@example.test").collect_all()

    assert snapshot.domain.source_dc == "DC01.example.test"
    assert snapshot.current_principal.name == "operator@example.test"
    assert len(snapshot.certificate_authorities) == 1
    assert len(snapshot.certificate_templates) == 1
    assert len(snapshot.publications) == 1
    assert len(snapshot.enrollment_endpoints) == 1
    assert snapshot.domain.adcs_present
    assert snapshot.domain.forest_name == "example.test"
    assert {principal.sid for principal in snapshot.principals} >= {
        snapshot.current_principal.sid,
        "S-1-5-11",
    }
    assert snapshot.complete
    assert (
        snapshot.certificate_templates[0].security_descriptor.dacl[0].principal_name
        == "Authenticated Users"
    )
    assert any(flags == 0x05 for _, _, flags in directory.calls)


def test_missing_security_descriptor_marks_snapshot_incomplete(monkeypatch) -> None:
    directory = FakeDirectory()
    monkeypatch.setattr(
        "ce2t.enumeration.certificate_services.parse_security_descriptor",
        lambda _: SecurityDescriptor(owner_sid=None, dacl=()),
    )
    original_search = directory.search

    def without_descriptor(*args, **kwargs):
        entries = original_search(*args, **kwargs)
        if entries and "CN=Certificate Templates" in args[0]:
            template = entries[0]
            return [
                RawDirectoryEntry(
                    dn=template.dn,
                    attributes=template.attributes,
                    raw_attributes={"objectGUID": template.raw_attributes["objectGUID"]},
                )
            ]
        return entries

    directory.search = without_descriptor  # type: ignore[method-assign]
    snapshot = DataCollector(directory, "example.test", "operator@example.test").collect_all()
    assert not snapshot.complete
    assert any(
        "Security descriptor missing for ESC1" in error for error in snapshot.collection_errors
    )
