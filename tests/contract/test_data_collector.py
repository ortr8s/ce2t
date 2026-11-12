from __future__ import annotations

from dataclasses import replace

import pytest
from impacket.ldap import ldaptypes

from ce2t.application.scan.all import ScanService
from ce2t.enumeration.data_collector import DataCollector
from ce2t.exceptions import ConfigurationError
from ce2t.models import AccessControlEntry, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
    WRITE_DACL,
)
from ce2t.transport.interfaces import RawDirectoryEntry
from ce2t.workspace.store import WorkspaceStore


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
                            "1\n2\n0\n"
                            "https://ca01.example.test/TEST-CA_CES_Kerberos/service.svc/CES\n0"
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
        if base.startswith("CN=Public Key Services,"):
            return [
                RawDirectoryEntry(
                    dn=base,
                    attributes={"cn": "Public Key Services", "objectClass": ["top", "container"]},
                    raw_attributes={
                        "objectGUID": [bytes(range(48, 64))],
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
    assert [(item.name, item.object_class) for item in snapshot.pki_objects] == [
        ("Public Key Services", "container")
    ]
    assert snapshot.pki_objects[0].security_descriptor.dacl[0].principal_name == (
        "Authenticated Users"
    )
    pki_search = next(call for call in directory.calls if call[0].startswith("CN=Public Key"))
    assert "(!(objectClass=pKICertificateTemplate))" in pki_search[1]
    assert "(!(objectClass=pKIEnrollmentService))" in pki_search[1]
    assert pki_search[2] == 0x05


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


def test_issuance_policy_group_link_is_collected_and_resolved(monkeypatch) -> None:
    directory = FakeDirectory()
    monkeypatch.setattr(
        "ce2t.enumeration.certificate_services.parse_security_descriptor",
        lambda _: SecurityDescriptor(owner_sid="S-1-5-32-544", dacl=()),
    )
    original_search = directory.search
    policy_dn = (
        "CN=1.ABCDEF,CN=OID,CN=Public Key Services,CN=Services,"
        "CN=Configuration,DC=example,DC=test"
    )
    group_dn = "CN=ESC13 Group,CN=Users,DC=example,DC=test"

    def search(base, ldap_filter, attributes, **kwargs):
        if kwargs.get("scope") == "BASE" and base == group_dn:
            return [
                RawDirectoryEntry(
                    dn=group_dn,
                    attributes={
                        "cn": "ESC13 Group",
                        "objectSid": "S-1-5-21-111-222-333-1201",
                        "objectClass": ["top", "group"],
                        "sAMAccountName": "ESC13 Group",
                    },
                    raw_attributes={"objectGUID": [bytes(range(64, 80))], "tokenGroups": []},
                )
            ]
        entries = original_search(base, ldap_filter, attributes, **kwargs)
        if base.startswith("CN=Public Key Services,"):
            assert "msDS-OIDToGroupLink" in attributes
            entries.append(
                RawDirectoryEntry(
                    dn=policy_dn,
                    attributes={
                        "cn": "1.ABCDEF",
                        "objectClass": ["top", "msPKI-Enterprise-Oid"],
                        "msPKI-Cert-Template-OID": "1.3.6.1.4.1.311.21.8.1.2",
                        "msDS-OIDToGroupLink": group_dn,
                    },
                    raw_attributes={
                        "objectGUID": [bytes(range(80, 96))],
                        "nTSecurityDescriptor": [b"fixture"],
                    },
                )
            )
        return entries

    directory.search = search  # type: ignore[method-assign]
    snapshot = DataCollector(directory, "example.test", "operator@example.test").collect_all()

    policy = next(item for item in snapshot.pki_objects if item.distinguished_name == policy_dn)
    assert policy.oid == "1.3.6.1.4.1.311.21.8.1.2"
    assert policy.group_link_dn == group_dn
    group = next(p for p in snapshot.principals if p.distinguished_name == group_dn)
    assert group.sid == "S-1-5-21-111-222-333-1201"
    assert snapshot.complete

def test_esc4_raw_directory_to_analysis_to_workspace(tmp_path):
    descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR()
    descriptor["Revision"] = b"\x01"
    descriptor["Sbz1"] = b"\x00"
    descriptor["Control"] = 0x8004
    descriptor["OwnerSid"] = ldaptypes.LDAP_SID()
    descriptor["OwnerSid"].fromCanonical("S-1-5-32-544")
    descriptor["GroupSid"] = b""
    descriptor["Sacl"] = b""
    acl = ldaptypes.ACL()
    acl["AclRevision"] = 2
    acl["Sbz1"] = acl["Sbz2"] = 0
    aces = []
    for allow, flags in ((False, 0x08), (True, 0)):
        ace = ldaptypes.ACE()
        body = ldaptypes.ACCESS_ALLOWED_ACE() if allow else ldaptypes.ACCESS_DENIED_ACE()
        ace["AceType"] = body.ACE_TYPE
        ace["AceFlags"] = flags
        body["Mask"] = ldaptypes.ACCESS_MASK()
        body["Mask"]["Mask"] = WRITE_DACL | ADS_RIGHT_DS_CONTROL_ACCESS
        body["Sid"] = ldaptypes.LDAP_SID()
        body["Sid"].fromCanonical("S-1-5-11")
        ace["Ace"] = body
        aces.append(ace)
    acl.aces = aces
    descriptor["Dacl"] = acl
    wire_bytes = descriptor.getData()
    directory = FakeDirectory()
    original_search = directory.search

    def search(*args, **kwargs):
        return [
            replace(
                entry,
                raw_attributes={
                    **entry.raw_attributes,
                    "nTSecurityDescriptor": [wire_bytes],
                },
            )
            if "nTSecurityDescriptor" in entry.raw_attributes
            else entry
            for entry in original_search(*args, **kwargs)
        ]

    directory.search = search
    database = WorkspaceStore(tmp_path).open("esc4")
    try:
        result = ScanService().run(
            directory, "example.test", "operator@example.test", database, "scan/all"
        )
        assert result.snapshot.complete
        # The fixture DACL grants Authenticated Users WriteDacl on every object, so the
        # PKI container and the CA enrollment object are also ESC5 findings.
        assert [finding.esc_id for finding in result.findings] == ["ESC1", "ESC4", "ESC5", "ESC5"]
        assert "WriteDacl" in result.findings[1].exploitability_reason
        assert {finding.affected_object for finding in result.findings[2:]} == {
            "Public Key Services",
            "EXAMPLE",
        }
        assert database.latest_snapshot() == result.snapshot
        assert database.active_findings() == list(result.findings)
    finally:
        database.close()


def _two_ca_directory(monkeypatch) -> FakeDirectory:
    directory = FakeDirectory()
    monkeypatch.setattr(
        "ce2t.enumeration.certificate_services.parse_security_descriptor",
        lambda _: SecurityDescriptor(owner_sid="S-1-5-32-544", dacl=()),
    )
    original_search = directory.search

    def search(*args, **kwargs):
        entries = original_search(*args, **kwargs)
        if "CN=Enrollment Services" in args[0]:
            first = entries[0]
            entries.append(
                RawDirectoryEntry(
                    dn=first.dn.replace("CN=EXAMPLE,", "CN=SECOND,"),
                    attributes={
                        **first.attributes,
                        "cn": "SECOND",
                        "dNSHostName": "CA02.example.test",
                    },
                    raw_attributes={
                        **first.raw_attributes,
                        "objectGUID": [bytes(range(64, 80))],
                    },
                )
            )
        return entries

    directory.search = search  # type: ignore[method-assign]
    return directory


def test_scan_assesses_only_the_ca_named_by_ca_host(monkeypatch, tmp_path) -> None:
    database = WorkspaceStore(tmp_path).open("one-ca")
    try:
        snapshot = (
            ScanService()
            .run(
                _two_ca_directory(monkeypatch),
                "example.test",
                "operator@example.test",
                database,
                "scan/all",
                ca_server="ca02.EXAMPLE.test",
            )
            .snapshot
        )
    finally:
        database.close()

    assert [ca.name for ca in snapshot.certificate_authorities] == ["SECOND"]
    assessed = snapshot.certificate_authorities[0].stable_id
    assert {item.ca_id for item in snapshot.publications} == {assessed}
    assert {item.ca_id for item in snapshot.enrollment_endpoints} == {assessed}


@pytest.mark.parametrize("ca_host", ["", "ca09.example.test"])
def test_collector_refuses_several_cas_without_a_matching_ca_host(monkeypatch, ca_host) -> None:
    collector = DataCollector(
        _two_ca_directory(monkeypatch), "example.test", "operator@example.test", ca_host
    )
    with pytest.raises(
        ConfigurationError,
        match=r"Set CA_HOST_NAME.*EXAMPLE \(CA01.example.test\), SECOND \(CA02.example.test\)",
    ):
        collector.collect_all()


def test_missing_actor_token_groups_mark_the_snapshot_incomplete(monkeypatch) -> None:
    directory = FakeDirectory()
    monkeypatch.setattr(
        "ce2t.enumeration.certificate_services.parse_security_descriptor",
        lambda _: SecurityDescriptor(owner_sid="S-1-5-32-544", dacl=()),
    )
    original_search = directory.search

    def search(*args, **kwargs):
        if list(args[2]) == ["tokenGroups"] and args[0].startswith("CN=Operator,"):
            return [RawDirectoryEntry(dn=args[0], attributes={}, raw_attributes={})]
        return original_search(*args, **kwargs)

    directory.search = search  # type: ignore[method-assign]
    snapshot = DataCollector(directory, "example.test", "operator@example.test").collect_all()

    assert not snapshot.complete
    assert any("tokenGroups" in error for error in snapshot.collection_errors)
