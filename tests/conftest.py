from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from ce2t.models import (
    AccessControlEntry,
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    DomainInfo,
    Principal,
    PrincipalType,
    SecurityDescriptor,
    TemplatePublication,
)
from ce2t.models.constants import (
    ADS_RIGHT_DS_CONTROL_ACCESS,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
    CLIENT_AUTH_OID,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
)
from ce2t.workspace.store import WorkspaceDatabase

pytest_plugins = ("pkinit_fixtures",)

DOMAIN_SID = "S-1-5-21-111-222-333"
USER_SID = f"{DOMAIN_SID}-1105"
DOMAIN_USERS_SID = f"{DOMAIN_SID}-513"
TEMPLATE_DN = (
    "CN=ESC1,CN=Certificate Templates,CN=Public Key Services,CN=Services,"
    "CN=Configuration,DC=example,DC=test"
)


@pytest.fixture(autouse=True)
def _connect_finds_no_published_ca(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shell tests connect to fake directories; none of them publishes a CA to choose."""
    monkeypatch.setattr(
        "ce2t.shell.commands.published_authorities", lambda directory, domain: ()
    )


def snapshot_factory(
    *,
    name_flags: int = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    eku_oids: tuple[str, ...] = (CLIENT_AUTH_OID,),
    enrollment_flags: int = 0,
    signatures: int = 0,
    enrollment_sid: str = DOMAIN_USERS_SID,
    published: bool = True,
    descriptor: bool = True,
    complete: bool = True,
    scan_id: str = "scan-0001",
) -> CollectionSnapshot:
    security_descriptor = None
    if descriptor:
        security_descriptor = SecurityDescriptor(
            owner_sid=f"{DOMAIN_SID}-512",
            dacl=(
                AccessControlEntry(
                    principal_sid=enrollment_sid,
                    access_mask=ADS_RIGHT_DS_CONTROL_ACCESS,
                    allow=True,
                    object_type=CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
                ),
            ),
        )
    template = CertificateTemplate(
        stable_id="template-guid",
        name="ESC1",
        display_name="ESC1",
        distinguished_name=TEMPLATE_DN,
        schema_version=2,
        eku_oids=eku_oids,
        application_policy_oids=(),
        name_flags=name_flags,
        enrollment_flags=enrollment_flags,
        authorized_signatures_required=signatures,
        security_descriptor=security_descriptor,
    )
    ca = CertificateAuthority(
        stable_id="ca-guid",
        name="TEST-CA",
        dns_host_name="ca01.example.test",
        distinguished_name=(
            "CN=TEST-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,"
            "CN=Configuration,DC=example,DC=test"
        ),
        published_template_names=("ESC1",) if published else (),
    )
    principal = Principal(
        sid=USER_SID,
        name="operator@example.test",
        distinguished_name="CN=Operator,CN=Users,DC=example,DC=test",
        principal_type=PrincipalType.USER,
        token_sids=frozenset({USER_SID, DOMAIN_USERS_SID, "S-1-5-11", "S-1-1-0"}),
        privileged=False,
    )
    return CollectionSnapshot(
        scan_id=scan_id,
        captured_at=datetime(2026, 8, 17, tzinfo=UTC),
        domain=DomainInfo(
            dns_name="example.test",
            default_naming_context="DC=example,DC=test",
            configuration_naming_context="CN=Configuration,DC=example,DC=test",
            domain_sid=DOMAIN_SID,
            source_dc="dc01.example.test",
        ),
        certificate_authorities=(ca,),
        certificate_templates=(template,),
        publications=(
            (TemplatePublication(ca_id=ca.stable_id, template_id=template.stable_id),)
            if published
            else ()
        ),
        current_principal=principal,
        complete=complete,
        principals=(principal,),
        collection_errors=() if complete else ("Security descriptor missing",),
    )


@pytest.fixture
def vulnerable_snapshot() -> CollectionSnapshot:
    return snapshot_factory()


@pytest.fixture
def secure_snapshot(vulnerable_snapshot: CollectionSnapshot) -> CollectionSnapshot:
    template = replace(vulnerable_snapshot.certificate_templates[0], name_flags=0)
    return replace(vulnerable_snapshot, certificate_templates=(template,))


_open_workspaces: list[WorkspaceDatabase] = []


def track_workspace(workspace: WorkspaceDatabase) -> WorkspaceDatabase:
    """Close this workspace once the running test ends."""
    _open_workspaces.append(workspace)
    return workspace


@pytest.fixture(autouse=True)
def _close_tracked_workspaces() -> Iterator[None]:
    yield
    while _open_workspaces:
        _open_workspaces.pop().close()
