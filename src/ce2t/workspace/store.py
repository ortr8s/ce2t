from __future__ import annotations

import json
import os
import re
import sqlite3
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.codecs.ca_templates import parse_templates
from ce2t.exceptions import WorkspaceError
from ce2t.models import (
    AccessControlEntry,
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    DomainInfo,
    EndpointAuthType,
    EndpointProtocol,
    EnrollmentEndpoint,
    Evidence,
    ExploitabilityStatus,
    ExploitPath,
    Finding,
    ObjectReference,
    PKIObject,
    Principal,
    PrincipalType,
    ReferenceRole,
    SecurityDescriptor,
    TemplatePublication,
)
from ce2t.models.ca_policy import policy_from_dict, policy_to_dict
from ce2t.workspace.migrations import (
    SCHEMA_V1,
    SCHEMA_V2,
    SCHEMA_V3,
    SCHEMA_V4,
    SCHEMA_V5,
    SCHEMA_V6,
    SCHEMA_V7,
    SCHEMA_V8,
    SCHEMA_V9,
    SCHEMA_V10,
)

WORKSPACE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _unread_ca_checks(snapshot: CollectionSnapshot) -> set[tuple[str, str]]:
    """Protect prior findings when the fields needed to reassess them are missing."""
    unread: set[tuple[str, str]] = set()
    for ca in snapshot.certificate_authorities:
        policy = ca.service_policy
        observed = {
            "ESC6": (
                policy is not None
                and policy.uses_default_policy_module()
                and policy.edit_flags is not None
            ),
            "ESC11": policy is not None and policy.interface_flags is not None,
            "ESC16": policy is not None and policy.disabled_extensions is not None,
            "ESC7": False,
        }
        if policy is not None and policy.security is not None:
            try:
                parse_policy_acl(policy.security)
                observed["ESC7"] = True
            except (ValueError, UnicodeError):
                pass
        endpoints = [
            endpoint
            for endpoint in snapshot.enrollment_endpoints
            if endpoint.ca_id == ca.stable_id
            and endpoint.protocol in (EndpointProtocol.HTTP, EndpointProtocol.HTTPS)
        ]
        observed["ESC8"] = bool(endpoints) and all(
            endpoint.reachable is False
            or endpoint.ntlm_enabled is False
            or (
                endpoint.reachable is True
                and endpoint.ntlm_enabled is True
                and (
                    endpoint.protocol is EndpointProtocol.HTTP
                    or endpoint.extended_protection is not None
                )
            )
            for endpoint in endpoints
        )
        unread.update(
            (ca.distinguished_name.casefold(), esc_id)
            for esc_id, complete in observed.items()
            if not complete
        )
    return unread


MODIFICATION_STATES = frozenset({"planned", "applied", "restored", "restore_failed"})
# How the object was changed: attribute writes, or the object itself was created.
MODIFICATION_OPERATIONS = frozenset({"modify", "create"})


@dataclass(frozen=True, slots=True)
class DirectoryModification:
    """One recorded change to one directory object: attribute writes, or its creation."""

    id: int
    module_name: str
    distinguished_name: str
    object_name: str
    original: dict[str, tuple[str, ...] | None]
    applied: dict[str, tuple[str, ...] | None]
    state: str
    detail: str
    created_at: str
    operation: str = "modify"


@dataclass(frozen=True, slots=True)
class CAModification:
    """Original and intended CA property values, committed before RPC."""

    id: int
    module_name: str
    ca_id: str
    domain: str
    ca_name: str
    ca_host: str
    address: str
    actor_sid: str
    original: bytes
    applied: bytes
    state: str
    detail: str
    created_at: str
    operation: str = "GRANT_OFFICER"


def _modification_values(payload: str) -> dict[str, tuple[str, ...] | None]:
    stored = json.loads(payload)
    return {
        name: None if value is None else tuple(value) for name, value in stored.items()
    }


class WorkspaceDatabase:
    def __init__(self, root: Path, name: str) -> None:
        if not WORKSPACE_NAME.fullmatch(name):
            raise WorkspaceError(
                "Workspace name must contain only letters, digits, dot, underscore, or hyphen"
            )
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.is_symlink():
            raise WorkspaceError("Workspace root cannot be a symbolic link")
        os.chmod(root, 0o700)
        self.name = name
        self.directory = root / name
        if self.directory.is_symlink():
            raise WorkspaceError("Workspace directory cannot be a symbolic link")
        self.directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "workspace.sqlite3"
        if self.path.is_symlink():
            raise WorkspaceError("Workspace database cannot be a symbolic link")
        self._connection = sqlite3.connect(self.path)
        os.chmod(self.path, 0o600)
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.execute("PRAGMA synchronous = FULL")
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._migrate()

    def _migrate(self) -> None:
        try:
            with self._connection:
                self._connection.executescript(SCHEMA_V1)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (1)"
                )
                self._connection.executescript(SCHEMA_V2)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (2)"
                )
                self._connection.executescript(SCHEMA_V3)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (3)"
                )
                self._connection.executescript(SCHEMA_V4)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (4)"
                )
                self._connection.executescript(SCHEMA_V5)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (5)"
                )
                self._connection.executescript(SCHEMA_V6)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (6)"
                )
                self._connection.executescript(SCHEMA_V7)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (7)"
                )
                # ALTER TABLE is not idempotent, so this one runs once per workspace.
                if self._connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = 8"
                ).fetchone() is None:
                    self._connection.executescript(SCHEMA_V8)
                    self._connection.execute(
                        "INSERT INTO schema_migrations(version) VALUES (8)"
                    )
                self._connection.executescript(SCHEMA_V9)
                self._connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (9)"
                )
                if self._connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = 10"
                ).fetchone() is None:
                    self._connection.executescript(SCHEMA_V10)
                self._connection.execute(
                    "INSERT OR IGNORE INTO workspace(singleton, name) VALUES (1, ?)",
                    (self.name,),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("SQLite workspace migration failed") from exc

    def save_assessment(
        self, snapshot: CollectionSnapshot, findings: list[Finding], module_name: str
    ) -> None:
        try:
            with self._connection:
                if snapshot.complete:
                    unread = _unread_ca_checks(snapshot)
                    active = self._connection.execute(
                        "SELECT id, affected_reference, esc_id FROM findings "
                        "WHERE lifecycle = 'active'"
                    ).fetchall()
                    self._connection.executemany(
                        """
                        UPDATE findings SET lifecycle = 'superseded'
                        WHERE id = ? AND lifecycle = 'active'
                        """,
                        (
                            (finding_id,)
                            for finding_id, reference, esc_id in active
                            if (reference.casefold(), esc_id) not in unread
                        ),
                    )
                self._insert_scan(snapshot)
                self._insert_domain(snapshot)
                self._insert_principals(snapshot)
                self._insert_authorities(snapshot)
                self._insert_templates(snapshot)
                self._insert_publications(snapshot)
                self._insert_endpoints(snapshot)
                self._insert_verification(snapshot)
                self._insert_pki_objects(snapshot)
                for finding in findings:
                    self._connection.execute(
                        """
                        UPDATE findings SET lifecycle = 'superseded'
                        WHERE lifecycle = 'active' AND fingerprint = ?
                        """,
                        (finding.fingerprint,),
                    )
                    self._insert_finding(finding)
                self._connection.execute(
                    """
                    INSERT INTO module_runs(scan_id, module_name, status, redacted_options_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (snapshot.scan_id, module_name, "ok", "{}"),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not atomically persist assessment") from exc

    def _insert_scan(self, snapshot: CollectionSnapshot) -> None:
        self._connection.execute(
            """
            INSERT INTO scan_runs(
                id, captured_at, domain_name, source_dc, current_principal_sid,
                current_principal_name, complete, collection_errors_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                snapshot.scan_id,
                snapshot.captured_at.isoformat(),
                snapshot.domain.dns_name,
                snapshot.domain.source_dc,
                snapshot.current_principal.sid,
                snapshot.current_principal.name,
                int(snapshot.complete),
                json.dumps(snapshot.collection_errors),
            ),
        )

    def _insert_domain(self, snapshot: CollectionSnapshot) -> None:
        domain = snapshot.domain
        self._connection.execute(
            """
            INSERT INTO domain_context(
                scan_id, forest_name, root_domain_naming_context, default_naming_context,
                configuration_naming_context, domain_sid, adcs_present,
                strong_certificate_binding_enforcement, certificate_mapping_methods
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                snapshot.scan_id,
                domain.forest_name,
                domain.root_domain_naming_context,
                domain.default_naming_context,
                domain.configuration_naming_context,
                domain.domain_sid,
                int(domain.adcs_present),
                domain.strong_certificate_binding_enforcement,
                domain.certificate_mapping_methods,
            ),
        )

    def _insert_principals(self, snapshot: CollectionSnapshot) -> None:
        principals = {principal.sid.upper(): principal for principal in snapshot.principals}
        principals[snapshot.current_principal.sid.upper()] = snapshot.current_principal
        for principal in principals.values():
            principal_type = (
                principal.principal_type.value
                if isinstance(principal.principal_type, PrincipalType)
                else str(principal.principal_type)
            )
            self._connection.execute(
                """
                INSERT INTO principals(
                    scan_id, sid, name, distinguished_name, principal_type, token_sids_json,
                    privileged
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    principal.sid,
                    principal.name,
                    principal.distinguished_name,
                    principal_type,
                    json.dumps(sorted(principal.token_sids)),
                    int(principal.privileged),
                ),
            )
            self._connection.execute(
                """
                INSERT INTO principal_details(
                    scan_id, sid, sam_account_name, user_principal_name, object_guid
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    principal.sid,
                    principal.sam_account_name,
                    principal.user_principal_name,
                    principal.object_guid,
                ),
            )

    def _insert_authorities(self, snapshot: CollectionSnapshot) -> None:
        for authority in snapshot.certificate_authorities:
            self._connection.execute(
                """
                INSERT INTO certificate_authorities(
                    scan_id, stable_id, name, dns_host_name, distinguished_name
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    authority.stable_id,
                    authority.name,
                    authority.dns_host_name,
                    authority.distinguished_name,
                ),
            )
            self._connection.execute(
                """
                INSERT INTO certificate_authority_details(
                    scan_id, stable_id, published_template_names_json, ca_certificate_dn,
                    enrollment_server_values_json, security_descriptor_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    authority.stable_id,
                    json.dumps(authority.published_template_names),
                    authority.ca_certificate_dn,
                    json.dumps(authority.enrollment_server_values),
                    _descriptor_json(authority.security_descriptor),
                ),
            )
            if authority.service_policy is not None:
                self._connection.execute(
                    """
                    INSERT INTO ca_service_policies(
                        scan_id, ca_id, policy_json
                    ) VALUES (?, ?, ?)
                    """,
                    (
                        snapshot.scan_id,
                        authority.stable_id,
                        json.dumps(policy_to_dict(authority.service_policy)),
                    ),
                )

    def _insert_verification(self, snapshot: CollectionSnapshot) -> None:
        target = None
        if snapshot.esc3_target is not None:
            target = asdict(snapshot.esc3_target)
            target["token_sids"] = sorted(snapshot.esc3_target.token_sids)
        self._connection.execute(
            """
            INSERT INTO esc3_verification(
                scan_id, target_json, attributes_json, errors_json
            ) VALUES (?, ?, ?, ?)
            """,
            (
                snapshot.scan_id,
                json.dumps(target),
                json.dumps(snapshot.esc3_target_attributes),
                json.dumps(snapshot.esc3_verification_errors),
            ),
        )

    def _insert_pki_objects(self, snapshot: CollectionSnapshot) -> None:
        for item in snapshot.pki_objects:
            self._connection.execute(
                """
                INSERT INTO pki_objects(
                    scan_id, stable_id, name, distinguished_name, object_class,
                    security_descriptor_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    item.stable_id,
                    item.name,
                    item.distinguished_name,
                    item.object_class,
                    _descriptor_json(item.security_descriptor),
                ),
            )
            self._connection.execute(
                """
                INSERT INTO pki_object_details(scan_id, stable_id, oid, group_link_dn)
                VALUES (?, ?, ?, ?)
                """,
                (snapshot.scan_id, item.stable_id, item.oid, item.group_link_dn),
            )

    def _insert_templates(self, snapshot: CollectionSnapshot) -> None:
        for template in snapshot.certificate_templates:
            self._connection.execute(
                """
                INSERT INTO certificate_templates(
                    scan_id, stable_id, name, display_name, distinguished_name, schema_version,
                    eku_oids_json, application_policy_oids_json, name_flags, enrollment_flags,
                    authorized_signatures_required, security_descriptor_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    template.stable_id,
                    template.name,
                    template.display_name,
                    template.distinguished_name,
                    template.schema_version,
                    json.dumps(template.eku_oids),
                    json.dumps(template.application_policy_oids),
                    template.name_flags,
                    template.enrollment_flags,
                    template.authorized_signatures_required,
                    _descriptor_json(template.security_descriptor),
                ),
            )
            self._connection.execute(
                """
                INSERT INTO certificate_template_details(
                    scan_id, stable_id, private_key_flags, minimum_key_size, template_oid,
                    ra_application_policy_oids_json, issuance_policy_oids_json,
                    superseded_template_names_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    template.stable_id,
                    template.private_key_flags,
                    template.minimum_key_size,
                    template.template_oid,
                    json.dumps(template.ra_application_policy_oids),
                    json.dumps(template.issuance_policy_oids),
                    json.dumps(template.superseded_template_names),
                ),
            )

    def _insert_publications(self, snapshot: CollectionSnapshot) -> None:
        for publication in snapshot.publications:
            self._connection.execute(
                """
                INSERT INTO template_publications(
                    scan_id, ca_id, template_id
                ) VALUES (?, ?, ?)
                """,
                (snapshot.scan_id, publication.ca_id, publication.template_id),
            )

    def _insert_endpoints(self, snapshot: CollectionSnapshot) -> None:
        for endpoint in snapshot.enrollment_endpoints:
            self._connection.execute(
                """
                INSERT INTO enrollment_endpoints(
                    scan_id, stable_id, ca_id, protocol, url, source, priority, authentication,
                    renewal_only, reachable, ntlm_enabled, extended_protection,
                    rpc_packet_privacy_required
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.scan_id,
                    endpoint.stable_id,
                    endpoint.ca_id,
                    endpoint.protocol.value,
                    endpoint.url,
                    endpoint.source,
                    endpoint.priority,
                    endpoint.authentication.value,
                    int(endpoint.renewal_only),
                    _optional_bool(endpoint.reachable),
                    _optional_bool(endpoint.ntlm_enabled),
                    _optional_bool(endpoint.extended_protection),
                    _optional_bool(endpoint.rpc_packet_privacy_required),
                ),
            )

    def _insert_finding(self, finding: Finding) -> None:
        self._connection.execute(
            """
            INSERT INTO findings(
                id, fingerprint, scan_id, lifecycle, esc_id, title, severity, confidence,
                exploitability, exploitability_reason, affected_object, affected_reference,
                description, remediation, prerequisites_json, exploit_module
            ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding.id,
                finding.fingerprint,
                finding.scan_id,
                finding.esc_id,
                finding.title,
                finding.severity,
                finding.confidence,
                finding.exploitability.value,
                finding.exploitability_reason,
                finding.affected_object,
                finding.affected_reference,
                finding.description,
                finding.remediation,
                json.dumps(finding.prerequisites),
                finding.exploit_module,
            ),
        )
        for path_ordinal, path in enumerate(finding.related):
            for ordinal, reference in enumerate(path.references):
                self._connection.execute(
                    """
                    INSERT INTO finding_references(
                        finding_id, path_ordinal, ordinal, role, stable_id, name,
                        distinguished_name
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.id,
                        path_ordinal,
                        ordinal,
                        reference.role.value,
                        reference.stable_id,
                        reference.name,
                        reference.distinguished_name,
                    ),
                )
        for ordinal, evidence in enumerate(finding.evidence):
            self._connection.execute(
                """
                INSERT INTO finding_evidence(
                    finding_id, ordinal, source_dn, attribute_name, observed_value,
                    expected_secure_value, explanation
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.id,
                    ordinal,
                    evidence.source_dn,
                    evidence.attribute_name,
                    evidence.observed_value,
                    evidence.expected_secure_value,
                    evidence.explanation,
                ),
            )

    def active_findings(self) -> list[Finding]:
        rows = self._connection.execute(
            """
            SELECT id, fingerprint, scan_id, esc_id, title, severity, confidence,
                   exploitability, exploitability_reason, affected_object,
                   affected_reference, description, remediation, prerequisites_json,
                   exploit_module
            FROM findings WHERE lifecycle = 'active'
            ORDER BY esc_id, affected_object
            """
        ).fetchall()
        findings: list[Finding] = []
        for row in rows:
            evidence_rows = self._connection.execute(
                """
                SELECT source_dn, attribute_name, observed_value,
                       expected_secure_value, explanation
                FROM finding_evidence WHERE finding_id = ? ORDER BY ordinal
                """,
                (row[0],),
            ).fetchall()
            findings.append(
                Finding(
                    id=row[0],
                    fingerprint=row[1],
                    scan_id=row[2],
                    esc_id=row[3],
                    title=row[4],
                    severity=row[5],
                    confidence=row[6],
                    exploitability=ExploitabilityStatus(row[7]),
                    exploitability_reason=row[8],
                    affected_object=row[9],
                    affected_reference=row[10],
                    description=row[11],
                    remediation=row[12],
                    evidence=tuple(Evidence(*evidence) for evidence in evidence_rows),
                    prerequisites=tuple(json.loads(row[13])),
                    exploit_module=row[14],
                    related=self._load_related(row[0]),
                )
            )
        return findings

    def _load_related(self, finding_id: str) -> tuple[ExploitPath, ...]:
        rows = self._connection.execute(
            """
            SELECT path_ordinal, role, stable_id, name, distinguished_name
            FROM finding_references WHERE finding_id = ? ORDER BY path_ordinal, ordinal
            """,
            (finding_id,),
        ).fetchall()
        paths: dict[int, list[ObjectReference]] = {}
        for path_ordinal, role, stable_id, name, distinguished_name in rows:
            paths.setdefault(int(path_ordinal), []).append(
                ObjectReference(
                    role=ReferenceRole(role),
                    stable_id=stable_id,
                    name=name,
                    distinguished_name=distinguished_name,
                )
            )
        return tuple(
            ExploitPath(references=tuple(paths[key])) for key in sorted(paths)
        )

    def finding_fingerprint(self, finding_id: str) -> str | None:
        """Fingerprint of a finding in any lifecycle, including superseded ones."""
        row = self._connection.execute(
            "SELECT fingerprint FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        return str(row[0]) if row is not None else None

    def last_scan_domain(self) -> str | None:
        row = self._connection.execute(
            "SELECT domain_name FROM scan_runs ORDER BY captured_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        return str(row[0]) if row is not None else None

    def latest_snapshot(self) -> CollectionSnapshot | None:
        scan = self._connection.execute(
            """
            SELECT id, captured_at, domain_name, source_dc, current_principal_sid,
                   complete, collection_errors_json
            FROM scan_runs ORDER BY captured_at DESC, rowid DESC LIMIT 1
            """
        ).fetchone()
        if scan is None:
            return None
        scan_id = str(scan[0])
        domain = self._load_domain(scan)
        principals = self._load_principals(scan_id)
        principal_by_sid = {item.sid.upper(): item for item in principals}
        current = principal_by_sid.get(str(scan[4]).upper())
        if current is None:
            raise WorkspaceError("Current principal is missing from the latest snapshot")
        authorities = self._load_authorities(scan_id)
        templates = self._load_templates(scan_id)
        publications = tuple(
            TemplatePublication(ca_id=row[0], template_id=row[1])
            for row in self._connection.execute(
                """
                SELECT ca_id, template_id FROM template_publications
                WHERE scan_id = ? ORDER BY ca_id, template_id
                """,
                (scan_id,),
            )
        )
        endpoints = self._load_endpoints(scan_id)
        pki_objects = self._load_pki_objects(scan_id)
        verification = self._connection.execute(
            "SELECT target_json, attributes_json, errors_json FROM esc3_verification "
            "WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        target = None
        attributes: tuple[tuple[str, str], ...] = ()
        verification_errors: tuple[str, ...] = ()
        if verification:
            payload = json.loads(verification[0])
            if payload:
                payload["token_sids"] = frozenset(payload["token_sids"])
                payload["principal_type"] = PrincipalType(payload["principal_type"])
                target = Principal(**payload)
            attributes = tuple((str(k), str(v)) for k, v in json.loads(verification[1]))
            verification_errors = tuple(json.loads(verification[2]))
        errors = list(json.loads(scan[6]))
        descriptors = [item.security_descriptor for item in authorities]
        descriptors.extend(item.security_descriptor for item in templates)
        descriptors.extend(item.security_descriptor for item in pki_objects)
        if any(sd is not None and not sd.access_evidence_complete for sd in descriptors):
            errors.append("Legacy ACL evidence lacks inheritance metadata; recollect the snapshot")
        return CollectionSnapshot(
            scan_id=scan_id,
            captured_at=datetime.fromisoformat(scan[1]),
            domain=domain,
            certificate_authorities=authorities,
            certificate_templates=templates,
            publications=publications,
            current_principal=current,
            complete=bool(scan[5]) and not errors,
            principals=principals,
            enrollment_endpoints=endpoints,
            collection_errors=tuple(errors),
            esc3_target=target,
            esc3_target_attributes=attributes,
            esc3_verification_errors=verification_errors,
            pki_objects=pki_objects,
        )

    def _load_domain(self, scan: tuple[Any, ...]) -> DomainInfo:
        detail = self._connection.execute(
            "SELECT * FROM domain_context WHERE scan_id = ?", (scan[0],)
        ).fetchone()
        if detail is None:
            return DomainInfo(
                dns_name=scan[2],
                default_naming_context="",
                configuration_naming_context="",
                domain_sid="",
                source_dc=scan[3],
            )
        return DomainInfo(
            dns_name=scan[2],
            source_dc=scan[3],
            forest_name=detail[1],
            root_domain_naming_context=detail[2],
            default_naming_context=detail[3],
            configuration_naming_context=detail[4],
            domain_sid=detail[5],
            adcs_present=bool(detail[6]),
            strong_certificate_binding_enforcement=detail[7],
            certificate_mapping_methods=detail[8],
        )

    def _load_principals(self, scan_id: str) -> tuple[Principal, ...]:
        rows = self._connection.execute(
            """
            SELECT p.sid, p.name, p.distinguished_name, p.principal_type,
                   p.token_sids_json, p.privileged,
                   COALESCE(d.sam_account_name, ''), COALESCE(d.user_principal_name, ''),
                   COALESCE(d.object_guid, '')
            FROM principals p
            LEFT JOIN principal_details d ON d.scan_id = p.scan_id AND d.sid = p.sid
            WHERE p.scan_id = ? ORDER BY p.sid
            """,
            (scan_id,),
        ).fetchall()
        return tuple(
            Principal(
                sid=row[0],
                name=row[1],
                distinguished_name=row[2],
                principal_type=PrincipalType(row[3]),
                token_sids=frozenset(json.loads(row[4])),
                privileged=bool(row[5]),
                sam_account_name=row[6],
                user_principal_name=row[7],
                object_guid=row[8],
            )
            for row in rows
        )

    def _load_authorities(self, scan_id: str) -> tuple[CertificateAuthority, ...]:
        rows = self._connection.execute(
            """
            SELECT a.stable_id, a.name, a.dns_host_name, a.distinguished_name,
                   COALESCE(d.published_template_names_json, '[]'),
                   COALESCE(d.ca_certificate_dn, ''),
                   COALESCE(d.enrollment_server_values_json, '[]'),
                   d.security_descriptor_json, p.policy_json
            FROM certificate_authorities a
            LEFT JOIN certificate_authority_details d
              ON d.scan_id = a.scan_id AND d.stable_id = a.stable_id
            LEFT JOIN ca_service_policies p
              ON p.scan_id = a.scan_id AND p.ca_id = a.stable_id
            WHERE a.scan_id = ? ORDER BY lower(a.name), a.stable_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(
            CertificateAuthority(
                stable_id=row[0],
                name=row[1],
                dns_host_name=row[2],
                distinguished_name=row[3],
                published_template_names=tuple(json.loads(row[4])),
                ca_certificate_dn=row[5],
                enrollment_server_values=tuple(json.loads(row[6])),
                security_descriptor=_descriptor_from_json(row[7]),
                service_policy=policy_from_dict(json.loads(row[8])) if row[8] else None,
            )
            for row in rows
        )

    def _load_templates(self, scan_id: str) -> tuple[CertificateTemplate, ...]:
        rows = self._connection.execute(
            """
            SELECT t.stable_id, t.name, t.display_name, t.distinguished_name,
                   t.schema_version, t.eku_oids_json, t.application_policy_oids_json,
                   t.name_flags, t.enrollment_flags, t.authorized_signatures_required,
                   t.security_descriptor_json,
                   COALESCE(d.private_key_flags, 0), COALESCE(d.minimum_key_size, 0),
                   COALESCE(d.template_oid, ''),
                   COALESCE(d.ra_application_policy_oids_json, '[]'),
                   COALESCE(d.issuance_policy_oids_json, '[]'),
                   COALESCE(d.superseded_template_names_json, '[]')
            FROM certificate_templates t
            LEFT JOIN certificate_template_details d
              ON d.scan_id = t.scan_id AND d.stable_id = t.stable_id
            WHERE t.scan_id = ? ORDER BY lower(t.name), t.stable_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(
            CertificateTemplate(
                stable_id=row[0],
                name=row[1],
                display_name=row[2],
                distinguished_name=row[3],
                schema_version=row[4],
                eku_oids=tuple(json.loads(row[5])),
                application_policy_oids=tuple(json.loads(row[6])),
                name_flags=row[7],
                enrollment_flags=row[8],
                authorized_signatures_required=row[9],
                security_descriptor=_descriptor_from_json(row[10]),
                private_key_flags=row[11],
                minimum_key_size=row[12],
                template_oid=row[13],
                ra_application_policy_oids=tuple(json.loads(row[14])),
                issuance_policy_oids=tuple(json.loads(row[15])),
                superseded_template_names=tuple(json.loads(row[16])),
            )
            for row in rows
        )

    def _load_pki_objects(self, scan_id: str) -> tuple[PKIObject, ...]:
        rows = self._connection.execute(
            """
            SELECT o.stable_id, o.name, o.distinguished_name, o.object_class,
                   o.security_descriptor_json, COALESCE(d.oid, ''),
                   COALESCE(d.group_link_dn, '')
            FROM pki_objects o
            LEFT JOIN pki_object_details d
              ON d.scan_id = o.scan_id AND d.stable_id = o.stable_id
            WHERE o.scan_id = ? ORDER BY lower(o.distinguished_name), o.stable_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(
            PKIObject(
                stable_id=row[0],
                name=row[1],
                distinguished_name=row[2],
                object_class=row[3],
                security_descriptor=_descriptor_from_json(row[4]),
                oid=row[5],
                group_link_dn=row[6],
            )
            for row in rows
        )

    def _load_endpoints(self, scan_id: str) -> tuple[EnrollmentEndpoint, ...]:
        rows = self._connection.execute(
            """
            SELECT stable_id, ca_id, protocol, url, source, priority, authentication,
                   renewal_only, reachable, ntlm_enabled, extended_protection,
                   rpc_packet_privacy_required
            FROM enrollment_endpoints
            WHERE scan_id = ? ORDER BY lower(url), stable_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(
            EnrollmentEndpoint(
                stable_id=row[0],
                ca_id=row[1],
                protocol=EndpointProtocol(row[2]),
                url=row[3],
                source=row[4],
                priority=row[5],
                authentication=EndpointAuthType(row[6]),
                renewal_only=bool(row[7]),
                reachable=_bool_or_none(row[8]),
                ntlm_enabled=_bool_or_none(row[9]),
                extended_protection=_bool_or_none(row[10]),
                rpc_packet_privacy_required=_bool_or_none(row[11]),
            )
            for row in rows
        )

    def record_modification(
        self,
        module_name: str,
        distinguished_name: str,
        object_name: str,
        original: Mapping[str, tuple[str, ...] | None],
        applied: Mapping[str, tuple[str, ...] | None],
        operation: str = "modify",
    ) -> int:
        """Commit original values for recovery before attempting a directory write.

        A creation has no original values and is undone by deleting the object.
        """
        if operation not in MODIFICATION_OPERATIONS:
            raise WorkspaceError(f"Unknown modification operation: {operation}")
        try:
            with self._connection:
                cursor = self._connection.execute(
                    """
                    INSERT INTO directory_modifications(
                        module_name, distinguished_name, object_name, original_json,
                        applied_json, state, operation
                    ) VALUES (?, ?, ?, ?, ?, 'planned', ?)
                    """,
                    (
                        module_name,
                        distinguished_name,
                        object_name,
                        json.dumps({name: value for name, value in original.items()}),
                        json.dumps({name: value for name, value in applied.items()}),
                        operation,
                    ),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not record the planned directory modification") from exc
        return int(cursor.lastrowid or 0)

    def update_modification(self, modification_id: int, state: str, detail: str = "") -> None:
        if state not in MODIFICATION_STATES:
            raise WorkspaceError(f"Unknown modification state: {state}")
        try:
            with self._connection:
                self._connection.execute(
                    """
                    UPDATE directory_modifications
                    SET state = ?, detail = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (state, detail, modification_id),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not update the directory modification record") from exc

    def open_modifications(
        self, distinguished_name: str | None = None
    ) -> tuple[DirectoryModification, ...]:
        """Modifications that were applied, or may have been, and are not restored yet."""
        query = """
            SELECT id, module_name, distinguished_name, object_name, original_json,
                   applied_json, state, detail, created_at, operation
            FROM directory_modifications
            WHERE state IN ('planned', 'applied', 'restore_failed')
        """
        parameters: tuple[str, ...] = ()
        if distinguished_name is not None:
            query += " AND distinguished_name = ?"
            parameters = (distinguished_name,)
        rows = self._connection.execute(query + " ORDER BY id", parameters).fetchall()
        return tuple(
            DirectoryModification(
                id=row[0],
                module_name=row[1],
                distinguished_name=row[2],
                object_name=row[3],
                original=_modification_values(row[4]),
                applied=_modification_values(row[5]),
                state=row[6],
                detail=row[7],
                created_at=row[8],
                operation=row[9],
            )
            for row in rows
        )

    def record_ca_modification(
        self, *, module_name: str, ca_id: str, domain: str, ca_name: str,
        ca_host: str, address: str, actor_sid: str, original: bytes, applied: bytes,
        operation: str = "GRANT_OFFICER",
    ) -> CAModification:
        if operation == "GRANT_OFFICER":
            parse_policy_acl(original)
            parse_policy_acl(applied)
        elif operation == "PUBLISH_TEMPLATE":
            parse_templates(original)
            parse_templates(applied)
        else:
            raise WorkspaceError(f"Unknown CA operation: {operation}")
        try:
            with self._connection:
                cursor = self._connection.execute(
                    """
                    INSERT INTO ca_modifications(
                        module_name, ca_id, domain, ca_name, ca_host, address,
                        actor_sid, original, applied, state, operation
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'planned', ?)
                    """,
                    (module_name, ca_id, domain, ca_name, ca_host, address,
                     actor_sid, original, applied, operation),
                )
            return next(record for record in self.open_ca_modifications()
                        if record.id == cursor.lastrowid)
        except sqlite3.Error as exc:
            raise WorkspaceError(
                "Could not record CA modification; check for an open record on this CA"
            ) from exc

    def update_ca_modification(self, identifier: int, state: str, detail: str = "") -> None:
        if state not in MODIFICATION_STATES:
            raise WorkspaceError(f"Unknown modification state: {state}")
        try:
            with self._connection:
                self._connection.execute(
                    """UPDATE ca_modifications
                       SET state = ?, detail = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?""",
                    (state, detail, identifier),
                )
        except sqlite3.Error as exc:
            raise WorkspaceError("Could not update the CA modification record") from exc

    def open_ca_modifications(self) -> tuple[CAModification, ...]:
        rows = self._connection.execute(
            """SELECT id, module_name, ca_id, domain, ca_name, ca_host, address,
                      actor_sid, original, applied, state, detail, created_at, operation
               FROM ca_modifications WHERE state != 'restored' ORDER BY id"""
        ).fetchall()
        return tuple(CAModification(*row) for row in rows)

    def close(self) -> None:
        self._connection.close()


class WorkspaceStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def open(self, name: str) -> WorkspaceDatabase:
        return WorkspaceDatabase(self.root, name)

    def list_workspaces(self) -> tuple[str, ...]:
        if not self.root.exists():
            return ()
        return tuple(
            sorted(
                path.name
                for path in self.root.iterdir()
                if path.is_dir() and not path.is_symlink() and WORKSPACE_NAME.fullmatch(path.name)
            )
        )


def _descriptor_json(descriptor: SecurityDescriptor | None) -> str | None:
    if descriptor is None:
        return None
    return json.dumps(
        {
            "owner_sid": descriptor.owner_sid,
            "null_dacl": descriptor.null_dacl,
            "access_evidence_complete": descriptor.access_evidence_complete,
            "dacl": [
                {
                    "principal_sid": ace.principal_sid,
                    "access_mask": ace.access_mask,
                    "allow": ace.allow,
                    "object_type": ace.object_type,
                    "inherited": ace.inherited,
                    "principal_name": ace.principal_name,
                    "inherit_only": ace.inherit_only,
                }
                for ace in descriptor.dacl
            ],
        }
    )


def _descriptor_from_json(value: str | None) -> SecurityDescriptor | None:
    if value is None:
        return None
    data = json.loads(value)
    return SecurityDescriptor(
        owner_sid=data.get("owner_sid"),
        dacl=tuple(AccessControlEntry(**ace) for ace in data.get("dacl", [])),
        null_dacl=data.get("null_dacl", False),
        access_evidence_complete=data.get("access_evidence_complete", False),
    )


def _optional_bool(value: bool | None) -> int | None:
    return None if value is None else int(value)


def _bool_or_none(value: int | None) -> bool | None:
    return None if value is None else bool(value)
