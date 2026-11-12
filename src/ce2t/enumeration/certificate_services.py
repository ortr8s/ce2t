from __future__ import annotations

from ce2t.enumeration.normalization import (
    integer_value,
    ra_application_policy_oids,
    safe_name,
    stable_id,
    string_value,
    string_values,
)
from ce2t.enumeration.security_descriptor import parse_security_descriptor
from ce2t.exceptions import SecurityDescriptorParseError
from ce2t.models import CertificateAuthority, CertificateTemplate, PKIObject, SecurityDescriptor
from ce2t.models.constants import (
    APPLICATION_POLICY_ATTRIBUTE,
    CERTIFICATE_NAME_FLAG_ATTRIBUTE,
    DACL_SECURITY_INFORMATION,
    ENROLLMENT_FLAG_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
    OWNER_SECURITY_INFORMATION,
    RA_APPLICATION_POLICIES_ATTRIBUTE,
    RA_SIGNATURE_ATTRIBUTE,
    TEMPLATE_SCHEMA_VERSION_ATTRIBUTE,
)
from ce2t.transport.interfaces import DirectoryTransport, RawDirectoryEntry

TEMPLATE_FILTER = "(objectClass=pKICertificateTemplate)"

TEMPLATE_ATTRIBUTES = (
    "cn",
    "displayName",
    "objectGUID",
    TEMPLATE_SCHEMA_VERSION_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
    APPLICATION_POLICY_ATTRIBUTE,
    CERTIFICATE_NAME_FLAG_ATTRIBUTE,
    ENROLLMENT_FLAG_ATTRIBUTE,
    RA_SIGNATURE_ATTRIBUTE,
    "msPKI-Private-Key-Flag",
    "msPKI-Minimal-Key-Size",
    "msPKI-Cert-Template-OID",
    RA_APPLICATION_POLICIES_ATTRIBUTE,
    "msPKI-Certificate-Policy",
    "msPKI-Supersede-Templates",
    "nTSecurityDescriptor",
)


class CertificateAuthorityEnumerator:
    def __init__(self, directory: DirectoryTransport) -> None:
        self._directory = directory

    def collect(
        self, configuration_naming_context: str
    ) -> tuple[tuple[CertificateAuthority, ...], tuple[str, ...]]:
        base = (
            "CN=Enrollment Services,CN=Public Key Services,CN=Services,"
            f"{configuration_naming_context}"
        )
        entries = self._directory.search(
            base,
            "(objectClass=pKIEnrollmentService)",
            [
                "cn",
                "dNSHostName",
                "certificateTemplates",
                "objectGUID",
                "cACertificateDN",
                "msPKI-Enrollment-Servers",
                "nTSecurityDescriptor",
            ],
            security_descriptor_flags=OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
        errors: list[str] = []
        authorities: list[CertificateAuthority] = []
        for entry in entries:
            descriptor = _descriptor(entry, errors)
            authorities.append(
                CertificateAuthority(
                    stable_id=stable_id(entry, errors),
                    name=string_value(entry.value("cn")),
                    dns_host_name=string_value(entry.value("dNSHostName")),
                    distinguished_name=entry.dn,
                    published_template_names=string_values(entry.value("certificateTemplates")),
                    ca_certificate_dn=string_value(entry.value("cACertificateDN")),
                    enrollment_server_values=string_values(entry.value("msPKI-Enrollment-Servers")),
                    security_descriptor=descriptor,
                )
            )
        return (
            tuple(sorted(authorities, key=lambda item: (item.name.casefold(), item.stable_id))),
            tuple(errors),
        )


class CertificateTemplateEnumerator:
    def __init__(self, directory: DirectoryTransport) -> None:
        self._directory = directory

    def collect(
        self, configuration_naming_context: str
    ) -> tuple[tuple[CertificateTemplate, ...], tuple[str, ...]]:
        base = (
            "CN=Certificate Templates,CN=Public Key Services,CN=Services,"
            f"{configuration_naming_context}"
        )
        entries = self._directory.search(
            base,
            TEMPLATE_FILTER,
            TEMPLATE_ATTRIBUTES,
            security_descriptor_flags=OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
        return self._parse(entries)

    def collect_one(
        self, distinguished_name: str
    ) -> tuple[tuple[CertificateTemplate, ...], tuple[str, ...]]:
        """Re-read one template, for rechecking prerequisites immediately before acting."""
        entries = self._directory.search(
            distinguished_name,
            TEMPLATE_FILTER,
            TEMPLATE_ATTRIBUTES,
            scope="BASE",
            security_descriptor_flags=OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
        return self._parse(entries)

    def _parse(
        self, entries: list[RawDirectoryEntry]
    ) -> tuple[tuple[CertificateTemplate, ...], tuple[str, ...]]:
        errors: list[str] = []
        templates: list[CertificateTemplate] = []
        for entry in entries:
            descriptor = _descriptor(entry, errors)
            schema_version = integer_value(
                entry.value(TEMPLATE_SCHEMA_VERSION_ATTRIBUTE),
                TEMPLATE_SCHEMA_VERSION_ATTRIBUTE,
                errors,
            )
            private_key_flags = integer_value(
                entry.value("msPKI-Private-Key-Flag"),
                "msPKI-Private-Key-Flag",
                errors,
            )
            templates.append(
                CertificateTemplate(
                    stable_id=stable_id(entry, errors),
                    name=string_value(entry.value("cn")),
                    display_name=string_value(entry.value("displayName"))
                    or string_value(entry.value("cn")),
                    distinguished_name=entry.dn,
                    schema_version=schema_version,
                    eku_oids=string_values(entry.value(EXTENDED_KEY_USAGE_ATTRIBUTE)),
                    application_policy_oids=string_values(
                        entry.value(APPLICATION_POLICY_ATTRIBUTE)
                    ),
                    name_flags=integer_value(
                        entry.value(CERTIFICATE_NAME_FLAG_ATTRIBUTE),
                        CERTIFICATE_NAME_FLAG_ATTRIBUTE,
                        errors,
                    ),
                    enrollment_flags=integer_value(
                        entry.value(ENROLLMENT_FLAG_ATTRIBUTE),
                        ENROLLMENT_FLAG_ATTRIBUTE,
                        errors,
                    ),
                    authorized_signatures_required=integer_value(
                        entry.value(RA_SIGNATURE_ATTRIBUTE),
                        RA_SIGNATURE_ATTRIBUTE,
                        errors,
                    ),
                    security_descriptor=descriptor,
                    private_key_flags=private_key_flags,
                    minimum_key_size=integer_value(
                        entry.value("msPKI-Minimal-Key-Size"),
                        "msPKI-Minimal-Key-Size",
                        errors,
                    ),
                    template_oid=string_value(entry.value("msPKI-Cert-Template-OID")),
                    ra_application_policy_oids=ra_application_policy_oids(
                        entry.value(RA_APPLICATION_POLICIES_ATTRIBUTE),
                        schema_version,
                        private_key_flags,
                        errors,
                    ),
                    issuance_policy_oids=string_values(entry.value("msPKI-Certificate-Policy")),
                    superseded_template_names=string_values(
                        entry.value("msPKI-Supersede-Templates")
                    ),
                )
            )
        return (
            tuple(sorted(templates, key=lambda item: (item.name.casefold(), item.stable_id))),
            tuple(errors),
        )


PKI_OBJECT_ATTRIBUTES = (
    "cn",
    "objectClass",
    "objectGUID",
    "msPKI-Cert-Template-OID",
    "msDS-OIDToGroupLink",
    "nTSecurityDescriptor",
)


class PKIObjectEnumerator:
    """PKI configuration objects; templates and CA objects have their own enumerators."""

    def __init__(self, directory: DirectoryTransport) -> None:
        self._directory = directory

    def collect(
        self, configuration_naming_context: str
    ) -> tuple[tuple[PKIObject, ...], tuple[str, ...]]:
        entries = self._directory.search(
            f"CN=Public Key Services,CN=Services,{configuration_naming_context}",
            "(&(objectClass=*)(!(objectClass=pKICertificateTemplate))"
            "(!(objectClass=pKIEnrollmentService)))",
            list(PKI_OBJECT_ATTRIBUTES),
            security_descriptor_flags=OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
        return self._parse(entries)

    def collect_one(
        self, distinguished_name: str
    ) -> tuple[tuple[PKIObject, ...], tuple[str, ...]]:
        """Re-read one PKI object, for rechecking prerequisites immediately before acting."""
        entries = self._directory.search(
            distinguished_name,
            "(objectClass=*)",
            list(PKI_OBJECT_ATTRIBUTES),
            scope="BASE",
            security_descriptor_flags=OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
        return self._parse(entries)

    def _parse(
        self, entries: list[RawDirectoryEntry]
    ) -> tuple[tuple[PKIObject, ...], tuple[str, ...]]:
        errors: list[str] = []
        objects: list[PKIObject] = []
        for entry in entries:
            classes = string_values(entry.value("objectClass"))
            objects.append(
                PKIObject(
                    stable_id=stable_id(entry, errors),
                    name=string_value(entry.value("cn")),
                    distinguished_name=entry.dn,
                    # AD lists objectClass from top to the most specific structural class.
                    object_class=classes[-1] if classes else "",
                    security_descriptor=_descriptor(entry, errors),
                    oid=string_value(entry.value("msPKI-Cert-Template-OID")),
                    group_link_dn=string_value(entry.value("msDS-OIDToGroupLink")),
                )
            )
        objects.sort(key=lambda item: (item.distinguished_name.casefold(), item.stable_id))
        return tuple(objects), tuple(errors)


def _descriptor(entry: RawDirectoryEntry, errors: list[str]) -> SecurityDescriptor | None:
    values = entry.raw_values("nTSecurityDescriptor")
    if not values:
        errors.append(f"Security descriptor missing for {safe_name(entry)}")
        return None
    try:
        return parse_security_descriptor(values[0])
    except SecurityDescriptorParseError as exc:
        errors.append(
            f"Security descriptor parse failed for {safe_name(entry)} ({exc.__class__.__name__})"
        )
        return None
