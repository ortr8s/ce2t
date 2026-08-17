from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from impacket.ldap.ldaptypes import LDAP_SID
from ldap3.utils.conv import escape_filter_chars

from ce2t.enumeration.security_descriptor import parse_security_descriptor
from ce2t.exceptions import CollectionError, SecurityDescriptorParseError
from ce2t.models import (
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    DomainInfo,
    Principal,
    TemplatePublication,
)
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    BUILTIN_ADMINISTRATORS_SID,
    EVERYONE_SID,
)
from ce2t.transport.interfaces import DirectoryTransport, RawDirectoryEntry


class DataCollector:
    """Internal read-only service that normalizes AD CS directory evidence."""

    def __init__(self, directory: DirectoryTransport, domain: str, username: str) -> None:
        self._directory = directory
        self._domain_name = domain
        self._username = username

    def collect_all(self) -> CollectionSnapshot:
        errors: list[str] = []
        root = self._single(
            self._directory.search(
                "",
                "(objectClass=*)",
                ["defaultNamingContext", "configurationNamingContext", "dnsHostName"],
                scope="BASE",
            ),
            "RootDSE",
        )
        default_nc = _string(root.value("defaultNamingContext"))
        config_nc = _string(root.value("configurationNamingContext"))
        source_dc = _string(root.value("dnsHostName")) or "unknown"
        if not default_nc or not config_nc:
            raise CollectionError("RootDSE did not expose required naming contexts")

        domain_entry = self._single(
            self._directory.search(
                default_nc, "(objectClass=domainDNS)", ["objectSid"], scope="BASE"
            ),
            "domain object",
        )
        domain_sid = _sid_value(domain_entry, "objectSid")
        if not domain_sid:
            raise CollectionError("Domain SID could not be normalized")

        principal, principal_errors = self._collect_current_principal(default_nc, domain_sid)
        errors.extend(principal_errors)
        cas, ca_errors = self._collect_cas(config_nc)
        errors.extend(ca_errors)
        templates, template_errors = self._collect_templates(config_nc)
        errors.extend(template_errors)
        publications = self._build_publications(cas, templates)

        return CollectionSnapshot(
            scan_id=str(uuid.uuid4()),
            captured_at=datetime.now(UTC),
            domain=DomainInfo(
                dns_name=self._domain_name,
                default_naming_context=default_nc,
                configuration_naming_context=config_nc,
                domain_sid=domain_sid,
                source_dc=source_dc,
            ),
            certificate_authorities=tuple(cas),
            certificate_templates=tuple(templates),
            publications=tuple(publications),
            current_principal=principal,
            complete=not errors,
            collection_errors=tuple(errors),
        )

    def _collect_current_principal(
        self, default_nc: str, domain_sid: str
    ) -> tuple[Principal, list[str]]:
        escaped = escape_filter_chars(self._username)
        if "@" in self._username:
            ldap_filter = f"(&(objectClass=user)(userPrincipalName={escaped}))"
        else:
            ldap_filter = (
                "(&(objectClass=user)(|"
                f"(sAMAccountName={escaped})(userPrincipalName={escaped})))"
            )
        entry = self._single(
            self._directory.search(
                default_nc,
                ldap_filter,
                [
                    "objectSid",
                    "sAMAccountName",
                    "userPrincipalName",
                    "distinguishedName",
                ],
            ),
            "authenticated principal",
        )
        sid = _sid_value(entry, "objectSid")
        if not sid:
            raise CollectionError("Authenticated principal SID could not be normalized")
        token_sids = {sid, EVERYONE_SID, AUTHENTICATED_USERS_SID}
        errors: list[str] = []
        token_entry = self._single(
            self._directory.search(
                entry.dn,
                "(objectClass=*)",
                ["tokenGroups"],
                scope="BASE",
            ),
            "authenticated principal token",
        )
        for value in token_entry.raw_values("tokenGroups"):
            try:
                token_sids.add(_sid_from_bytes(value))
            except ValueError:
                errors.append("A tokenGroups SID could not be normalized")
        privileged_sids = {
            BUILTIN_ADMINISTRATORS_SID,
            f"{domain_sid}-512",
            f"{domain_sid}-518",
            f"{domain_sid}-519",
        }
        name = _string(entry.value("userPrincipalName")) or _string(
            entry.value("sAMAccountName")
        )
        return (
            Principal(
                sid=sid,
                name=name,
                distinguished_name=entry.dn,
                principal_type="user",
                token_sids=frozenset(token_sids),
                privileged=bool(token_sids & privileged_sids),
            ),
            errors,
        )

    def _collect_cas(
        self, config_nc: str
    ) -> tuple[list[CertificateAuthority], list[str]]:
        base = f"CN=Enrollment Services,CN=Public Key Services,CN=Services,{config_nc}"
        entries = self._directory.search(
            base,
            "(objectClass=pKIEnrollmentService)",
            ["cn", "dNSHostName", "certificateTemplates", "objectGUID"],
        )
        errors: list[str] = []
        cas = [
            CertificateAuthority(
                stable_id=_stable_id(entry, errors),
                name=_string(entry.value("cn")),
                dns_host_name=_string(entry.value("dNSHostName")),
                distinguished_name=entry.dn,
                published_template_names=_strings(entry.value("certificateTemplates")),
            )
            for entry in entries
        ]
        return cas, errors

    def _collect_templates(
        self, config_nc: str
    ) -> tuple[list[CertificateTemplate], list[str]]:
        base = f"CN=Certificate Templates,CN=Public Key Services,CN=Services,{config_nc}"
        entries = self._directory.search(
            base,
            "(objectClass=pKICertificateTemplate)",
            [
                "cn",
                "displayName",
                "objectGUID",
                "msPKI-Template-Schema-Version",
                "pKIExtendedKeyUsage",
                "msPKI-Certificate-Application-Policy",
                "msPKI-Certificate-Name-Flag",
                "msPKI-Enrollment-Flag",
                "msPKI-RA-Signature",
                "nTSecurityDescriptor",
            ],
            security_descriptor_flags=0x05,
        )
        templates: list[CertificateTemplate] = []
        errors: list[str] = []
        for entry in entries:
            descriptor = None
            raw_descriptors = entry.raw_values("nTSecurityDescriptor")
            if raw_descriptors:
                try:
                    descriptor = parse_security_descriptor(raw_descriptors[0])
                except SecurityDescriptorParseError as exc:
                    errors.append(
                        f"Security descriptor parse failed for {_safe_name(entry)} "
                        f"({exc.__class__.__name__})"
                    )
            else:
                errors.append(f"Security descriptor missing for {_safe_name(entry)}")
            templates.append(
                CertificateTemplate(
                    stable_id=_stable_id(entry, errors),
                    name=_string(entry.value("cn")),
                    display_name=_string(entry.value("displayName"))
                    or _string(entry.value("cn")),
                    distinguished_name=entry.dn,
                    schema_version=_integer(
                        entry.value("msPKI-Template-Schema-Version"),
                        "msPKI-Template-Schema-Version",
                        errors,
                    ),
                    eku_oids=_strings(entry.value("pKIExtendedKeyUsage")),
                    application_policy_oids=_strings(
                        entry.value("msPKI-Certificate-Application-Policy")
                    ),
                    name_flags=_integer(
                        entry.value("msPKI-Certificate-Name-Flag"),
                        "msPKI-Certificate-Name-Flag",
                        errors,
                    ),
                    enrollment_flags=_integer(
                        entry.value("msPKI-Enrollment-Flag"),
                        "msPKI-Enrollment-Flag",
                        errors,
                    ),
                    authorized_signatures_required=_integer(
                        entry.value("msPKI-RA-Signature"),
                        "msPKI-RA-Signature",
                        errors,
                    ),
                    security_descriptor=descriptor,
                )
            )
        return templates, errors

    @staticmethod
    def _build_publications(
        cas: list[CertificateAuthority], templates: list[CertificateTemplate]
    ) -> list[TemplatePublication]:
        by_name = {template.name.casefold(): template for template in templates}
        publications: list[TemplatePublication] = []
        for ca in cas:
            for template_name in ca.published_template_names:
                template = by_name.get(template_name.casefold())
                if template is not None:
                    publications.append(
                        TemplatePublication(ca_id=ca.stable_id, template_id=template.stable_id)
                    )
        return publications

    @staticmethod
    def _single(entries: list[RawDirectoryEntry], label: str) -> RawDirectoryEntry:
        if len(entries) != 1:
            raise CollectionError(f"Expected one {label} entry, received {len(entries)}")
        return entries[0]


def _string(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return _string(value[0]) if value else ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _strings(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    values = value if isinstance(value, (list, tuple)) else [value]
    return tuple(_string(item) for item in values if _string(item))


def _integer(value: Any, attribute: str, errors: list[str]) -> int:
    text = _string(value)
    try:
        return int(text) if text else 0
    except ValueError:
        errors.append(f"Invalid integer value for {attribute}")
        return 0


def _sid_from_bytes(value: bytes) -> str:
    try:
        return str(LDAP_SID(data=value).formatCanonical())
    except Exception as exc:  # parser boundary for untrusted protocol bytes
        raise ValueError("Invalid SID bytes") from exc


def _sid_value(entry: RawDirectoryEntry, name: str) -> str:
    value = entry.value(name)
    if isinstance(value, str) and value.startswith("S-"):
        return value
    raw = entry.raw_values(name)
    if not raw:
        return ""
    try:
        return _sid_from_bytes(raw[0])
    except ValueError:
        return ""


def _stable_id(entry: RawDirectoryEntry, errors: list[str]) -> str:
    raw = entry.raw_values("objectGUID")
    if raw:
        try:
            return str(UUID(bytes_le=raw[0]))
        except ValueError:
            errors.append(f"Invalid objectGUID for {_safe_name(entry)}; using DN identity")
    value = _string(entry.value("objectGUID"))
    return value or entry.dn.casefold()


def _safe_name(entry: RawDirectoryEntry) -> str:
    return _string(entry.value("cn")) or "unnamed template"
