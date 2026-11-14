from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from datetime import datetime
from typing import Any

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
    PKIObject,
    Principal,
    PrincipalType,
    SecurityDescriptor,
    TemplatePublication,
)
from ce2t.models.ca_policy import policy_from_dict, policy_to_dict


class SnapshotRecords:
    """Snapshot persistence and reload; mixed into WorkspaceDatabase."""

    _connection: sqlite3.Connection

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

    def last_scan_domain(self) -> str | None:
        row = self._connection.execute(
            "SELECT domain_name FROM scan_runs ORDER BY captured_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        return str(row[0]) if row is not None else None

    def last_scan_ca_names(self) -> tuple[str, ...]:
        """CA common names of the latest scan, read without loading the whole snapshot."""
        return tuple(
            str(row[0])
            for row in self._connection.execute(
                """
                SELECT name FROM certificate_authorities
                WHERE scan_id = (
                    SELECT id FROM scan_runs ORDER BY captured_at DESC, rowid DESC LIMIT 1
                )
                ORDER BY name
                """
            )
        )

    def last_scan_template_names(self) -> tuple[str, ...]:
        """Template names (cn) of the latest scan, read without loading the whole snapshot."""
        return tuple(
            str(row[0])
            for row in self._connection.execute(
                """
                SELECT name FROM certificate_templates
                WHERE scan_id = (
                    SELECT id FROM scan_runs ORDER BY captured_at DESC, rowid DESC LIMIT 1
                )
                ORDER BY name
                """
            )
        )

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
