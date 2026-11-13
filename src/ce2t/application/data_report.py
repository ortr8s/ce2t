from __future__ import annotations

from collections.abc import Iterable

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.exceptions import ConfigurationError
from ce2t.models import (
    AccessControlEntry,
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    PKIObject,
    SecurityDescriptor,
)
from ce2t.models.constants import (
    ADS_RIGHT_DS_WRITE_PROP,
    APPLICATION_POLICY_NAMES,
    CA_ACCESS_ADMIN,
    CA_ACCESS_ENROLL,
    CA_ACCESS_OFFICER,
    CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT,
    DS_GENERIC_ALL,
    GENERIC_ALL,
    INHERIT_ONLY_ACE,
    REQDISP_MASK,
    REQDISP_PENDINGFIRST,
    WELL_KNOWN_PRINCIPAL_NAMES,
    WRITE_DACL,
    WRITE_OWNER,
)

COLON_COLUMN = 40
# msPKI-Certificate-Name-Flag (MS-CRTD 2.28).
NAME_FLAGS = {
    0x00000001: "EnrolleeSuppliesSubject",
    0x00000002: "AddEmail",
    0x00000004: "AddObjGuid",
    0x00000008: "OldCertSuppliesSubjectAndAltName",
    0x00000100: "AddDirectoryPath",
    0x00010000: "EnrolleeSuppliesSubjectAltName",
    0x00400000: "SubjectAltRequireDomainDns",
    0x00800000: "SubjectAltRequireSpn",
    0x01000000: "SubjectAltRequireDirectoryGuid",
    0x02000000: "SubjectAltRequireUpn",
    0x04000000: "SubjectAltRequireEmail",
    0x08000000: "SubjectAltRequireDns",
    0x10000000: "SubjectRequireDnsAsCn",
    0x20000000: "SubjectRequireEmail",
    0x40000000: "SubjectRequireCommonName",
    0x80000000: "SubjectRequireDirectoryPath",
}
# msPKI-Enrollment-Flag (MS-CRTD 2.26).
ENROLLMENT_FLAGS = {
    0x00000001: "IncludeSymmetricAlgorithms",
    0x00000002: "PendAllRequests",
    0x00000004: "PublishToKraContainer",
    0x00000008: "PublishToDs",
    0x00000010: "AutoEnrollmentCheckUserDsCertificate",
    0x00000020: "AutoEnrollment",
    0x00000040: "PreviousApprovalValidateReenrollment",
    0x00000080: "DomainAuthenticationNotRequired",
    0x00000100: "UserInteractionRequired",
    0x00000200: "AddTemplateName",
    0x00000400: "RemoveInvalidCertificateFromPersonalStore",
    0x00000800: "AllowEnrollOnBehalfOf",
    0x00001000: "AddOcspNocheck",
    0x00002000: "EnableKeyReuseOnNtTokenKeysetStorageFull",
    0x00004000: "NoRevocationInfoInIssuedCerts",
    0x00008000: "IncludeBasicConstraintsForEeCerts",
    0x00010000: "AllowPreviousApprovalKeyBasedRenewalValidateReenrollment",
    0x00020000: "IssuancePoliciesFromRequest",
    0x00040000: "SkipAutoRenewal",
    0x00080000: "NoSecurityExtension",
}
REQUEST_DISPOSITIONS = {0: "Pending", 1: "Issue", 2: "Deny", 3: "UseRequestAttributes"}
SCOPES = ("all", "ca", "template")


def collected_data_report(
    snapshot: CollectionSnapshot, scope: str = "all", template_name: str = ""
) -> str:
    """Render the snapshot, or only its CAs or one template, as certipy-style text."""
    report = _Report(snapshot)
    if scope == "all":
        report.overview()
        report.authorities()
        report.templates(snapshot.certificate_templates)
        report.pki_objects()
        report.principals()
    elif scope == "ca":
        report.authorities()
    elif scope == "template":
        wanted = template_name.casefold()
        matches = tuple(
            item
            for item in snapshot.certificate_templates
            if wanted in (item.name.casefold(), item.display_name.casefold())
        )
        if not matches:
            raise ConfigurationError(f"No collected template is named {template_name}")
        report.templates(matches)
    else:
        raise ConfigurationError(f"Data scope must be one of {', '.join(SCOPES)}")
    return "\n".join(report.lines) + "\n"


class _Report:
    def __init__(self, snapshot: CollectionSnapshot) -> None:
        self.snapshot = snapshot
        self.lines: list[str] = []
        self._names = dict(WELL_KNOWN_PRINCIPAL_NAMES)
        self._names.update(
            (item.sid.upper(), item.name)
            for item in (*snapshot.principals, snapshot.current_principal)
            if item.name
        )

    # -- layout ---------------------------------------------------------------------

    def heading(self, depth: int, text: object) -> None:
        self.lines.append(f"{'  ' * depth}{text}")

    def field(self, depth: int, key: str, value: object) -> None:
        values = list(value) if isinstance(value, (list, tuple)) else [value]
        texts = [str(item) for item in values] or ["<none>"]
        pad = "  " * depth
        self.lines.append(f"{pad}{key:<{COLON_COLUMN - len(pad)}}: {texts[0]}")
        self.lines.extend(f"{' ' * (COLON_COLUMN + 2)}{item}" for item in texts[1:])

    def principal(self, sid: str) -> str:
        name = self._names.get(sid.upper())
        return f"{name} ({sid})" if name else sid

    # -- sections -------------------------------------------------------------------

    def overview(self) -> None:
        snapshot = self.snapshot
        domain = snapshot.domain
        actor = snapshot.current_principal
        self.heading(0, "Collection")
        self.field(1, "Scan ID", snapshot.scan_id)
        self.field(1, "Captured", snapshot.captured_at.isoformat(timespec="seconds"))
        self.field(1, "Domain", domain.dns_name)
        self.field(1, "Forest", domain.forest_name or "<unknown>")
        self.field(1, "Domain SID", domain.domain_sid)
        self.field(1, "Source Domain Controller", domain.source_dc)
        self.field(1, "Connected Account", f"{actor.name} ({actor.sid})")
        self.field(1, "Account Privileged", actor.privileged)
        self.field(
            1, "Account Token", sorted(self.principal(sid) for sid in actor.token_sids)
        )
        self.field(1, "Collection Complete", snapshot.complete)
        errors = snapshot.collection_errors + snapshot.esc3_verification_errors
        self.field(1, "Collection Errors", list(errors))

    def authorities(self) -> None:
        self.heading(0, "Certificate Authorities")
        if not self.snapshot.certificate_authorities:
            self.heading(1, "<none collected>")
        for index, authority in enumerate(self.snapshot.certificate_authorities):
            self.heading(1, index)
            self._authority(authority)

    def templates(self, templates: Iterable[CertificateTemplate]) -> None:
        self.heading(0, "Certificate Templates")
        authorities = {item.stable_id: item.name for item in self.snapshot.certificate_authorities}
        for index, template in enumerate(templates):
            published = sorted(
                authorities[item.ca_id]
                for item in self.snapshot.publications
                if item.template_id == template.stable_id and item.ca_id in authorities
            )
            self.heading(1, index)
            self._template(template, published)

    def pki_objects(self) -> None:
        self.heading(0, "PKI Objects")
        for index, item in enumerate(self.snapshot.pki_objects):
            self.heading(1, index)
            self._pki_object(item)

    def principals(self) -> None:
        self.heading(0, "Principals")
        for index, item in enumerate(sorted(self.snapshot.principals, key=lambda p: p.name)):
            self.heading(1, index)
            self.field(2, "Name", item.name)
            self.field(2, "SID", item.sid)
            self.field(2, "Type", item.principal_type.value)
            self.field(2, "Privileged", item.privileged)

    # -- entries --------------------------------------------------------------------

    def _authority(self, authority: CertificateAuthority) -> None:
        self.field(2, "CA Name", authority.name)
        self.field(2, "DNS Name", authority.dns_host_name)
        self.field(2, "Distinguished Name", authority.distinguished_name)
        self.field(2, "Certificate Subject", authority.ca_certificate_dn or "<none>")
        self.field(2, "Published Templates", sorted(authority.published_template_names))
        policy = authority.service_policy
        if policy is None:
            self.field(2, "CA Service Policy", "<not collected>")
        else:
            self.field(2, "Active Policy", policy.policy_module or "<unknown>")
            self.field(2, "Request Disposition", _disposition(policy.request_disposition))
            self.field(
                2, "User Specified SAN", _state(policy.allows_requester_san(), policy.edit_flags)
            )
            encryption = policy.accepts_unencrypted_rpc_requests()
            self.field(
                2,
                "Enforce Encryption for Requests",
                _state(None if encryption is None else not encryption, policy.interface_flags),
            )
            self.field(
                2,
                "Disabled Extensions",
                "<unknown>"
                if policy.disabled_extensions is None
                else list(policy.disabled_extensions),
            )
            self.field(2, "Enrollment Agent Restrictions", _state(policy.restrictions_enabled))
            self.field(2, "Officer Restrictions", _state(policy.officer_restrictions_enabled))
            sources = [f"{name}: {source}" for name, source in policy.field_sources]
            self.field(2, "Evidence Sources", sources)
            self.field(2, "Read Errors", list(policy.errors))
        self.heading(2, "Enrollment Endpoints")
        endpoints = [
            item for item in self.snapshot.enrollment_endpoints if item.ca_id == authority.stable_id
        ]
        if not endpoints:
            self.heading(3, "<none collected>")
        for endpoint in endpoints:
            self.heading(3, endpoint.url)
            self.field(4, "Source", endpoint.source)
            self.field(4, "Reachable", _answer(endpoint.reachable))
            self.field(4, "NTLM Accepted", _answer(endpoint.ntlm_enabled))
            self.field(4, "Extended Protection Required", _answer(endpoint.extended_protection))
        self.heading(2, "Permissions")
        self.heading(3, "Access Rights")
        self._service_rights(authority)
        self.heading(3, "Directory Object Control")
        self._control(4, authority.security_descriptor)

    def _service_rights(self, authority: CertificateAuthority) -> None:
        policy = authority.service_policy
        if policy is None or policy.security is None:
            self.field(4, "CA Service ACL", "<not collected>")
            return
        try:
            entries = parse_policy_acl(policy.security)
        except (ValueError, UnicodeError):
            self.field(4, "CA Service ACL", "<unreadable>")
            return
        if entries is None:
            self.field(4, "CA Service ACL", "NULL DACL: everyone has every right")
            return
        entries = tuple(item for item in entries if not item.flags & INHERIT_ONLY_ACE)
        for label, right in (
            ("ManageCa", CA_ACCESS_ADMIN),
            ("ManageCertificates", CA_ACCESS_OFFICER),
            ("Enroll", CA_ACCESS_ENROLL),
        ):
            self.field(
                4,
                label,
                [self.principal(item.sid) for item in entries if item.allow and item.mask & right],
            )
        denied = [
            f"{self.principal(item.sid)}: 0x{item.mask:08x}" for item in entries if not item.allow
        ]
        self.field(4, "Deny Entries", denied)

    def _template(self, template: CertificateTemplate, published: list[str]) -> None:
        self.field(2, "Template Name", template.name)
        self.field(2, "Display Name", template.display_name)
        self.field(2, "Distinguished Name", template.distinguished_name)
        self.field(2, "Certificate Authorities", published)
        self.field(2, "Enabled", bool(published))
        self.field(2, "Client Authentication", template.client_authentication_enabled())
        self.field(2, "Enrollment Agent", template.certificate_request_agent_enabled())
        self.field(2, "Any Purpose", template.any_purpose_eku() or template.has_no_eku())
        self.field(2, "Enrollee Supplies Subject", template.enrollee_supplies_subject())
        self.field(2, "Certificate Name Flag", _flags(template.name_flags, NAME_FLAGS))
        self.field(2, "Enrollment Flag", _flags(template.enrollment_flags, ENROLLMENT_FLAGS))
        self.field(2, "Private Key Flag", f"0x{template.private_key_flags & 0xFFFFFFFF:08x}")
        self.field(2, "Extended Key Usage", _policies(template.eku_oids))
        self.field(2, "Application Policies", _policies(template.application_policy_oids))
        self.field(2, "Requires Manager Approval", template.requires_manager_approval())
        self.field(2, "Authorized Signatures Required", template.authorized_signatures_required)
        self.field(2, "RA Application Policies", _policies(template.ra_application_policy_oids))
        self.field(2, "Issuance Policies", list(template.issuance_policy_oids))
        self.field(2, "Schema Version", template.schema_version)
        self.field(2, "Minimum RSA Key Length", template.minimum_key_size)
        self.field(2, "Template OID", template.template_oid or "<none>")
        self.field(2, "Superseded Templates", list(template.superseded_template_names))
        self.heading(2, "Permissions")
        descriptor = template.security_descriptor
        self.heading(3, "Enrollment Permissions")
        self.field(
            4,
            "Enrollment Rights",
            "<not collected>"
            if descriptor is None
            else [
                self.principal(ace.principal_sid)
                for ace in descriptor.dacl
                if ace.allow and ace.controls_enrollment
            ],
        )
        self.heading(3, "Object Control Permissions")
        self._control(4, descriptor)

    def _pki_object(self, item: PKIObject) -> None:
        self.field(2, "Name", item.name)
        self.field(2, "Class", item.object_class)
        self.field(2, "Distinguished Name", item.distinguished_name)
        if item.oid:
            self.field(2, "OID", item.oid)
        if item.group_link_dn:
            self.field(2, "Linked Group", item.group_link_dn)
        self.heading(2, "Object Control Permissions")
        self._control(3, item.security_descriptor)

    def _control(self, depth: int, descriptor: SecurityDescriptor | None) -> None:
        """Who each allow ACE names for a control right, and every deny ACE as it stands."""
        if descriptor is None:
            self.field(depth, "Security Descriptor", "<not collected>")
            return
        self.field(
            depth, "Owner", self.principal(descriptor.owner_sid) if descriptor.owner_sid else ""
        )
        if descriptor.null_dacl:
            self.field(depth, "DACL", "NULL DACL: everyone has every right")
            return
        allows = [ace for ace in descriptor.dacl if ace.allow and not ace.inherit_only]
        full = [
            ace
            for ace in allows
            if ace.access_mask & GENERIC_ALL or ace.access_mask & DS_GENERIC_ALL == DS_GENERIC_ALL
        ]
        self.field(depth, "Full Control Principals", self._holders(full))
        for label, right in (
            ("Write Owner Principals", WRITE_OWNER),
            ("Write Dacl Principals", WRITE_DACL),
        ):
            self.field(depth, label, self._holders(a for a in allows if a.access_mask & right))
        writers = [ace for ace in allows if ace.access_mask & ADS_RIGHT_DS_WRITE_PROP]
        self.field(
            depth,
            "Write Property Principals",
            self._holders(ace for ace in writers if ace.object_type is None),
        )
        # An ACE scoped to the enrollment right grants enrollment, listed above, not a write.
        self.field(
            depth,
            "Scoped Write Property",
            list(
                dict.fromkeys(
                    f"{self.principal(ace.principal_sid)}: {ace.object_type}"
                    for ace in writers
                    if ace.object_type not in (None, CERTIFICATE_ENROLLMENT_EXTENDED_RIGHT)
                )
            ),
        )
        self.field(
            depth,
            "Deny Entries",
            [
                f"{self.principal(ace.principal_sid)}: 0x{ace.access_mask:08x}"
                + (f" (only {ace.object_type})" if ace.object_type else "")
                for ace in descriptor.dacl
                if not ace.allow and not ace.inherit_only
            ],
        )

    def _holders(self, aces: Iterable[AccessControlEntry]) -> list[str]:
        return list(dict.fromkeys(self.principal(ace.principal_sid) for ace in aces))


def _flags(value: int, names: dict[int, str]) -> list[str]:
    value &= 0xFFFFFFFF  # The directory returns these 32-bit flags as signed integers.
    known = [name for bit, name in names.items() if value & bit]
    rest = value & ~sum(names)
    if rest:
        known.append(f"0x{rest:08x}")
    return known or ["<none>"]


def _policies(oids: Iterable[str]) -> list[str]:
    return [
        f"{APPLICATION_POLICY_NAMES[oid]} ({oid})" if oid in APPLICATION_POLICY_NAMES else oid
        for oid in oids
    ]


def _state(value: bool | None, raw: int | None = None) -> str:
    text = "Unknown" if value is None else "Enabled" if value else "Disabled"
    return text if raw is None else f"{text} (0x{raw:08x})"


def _answer(value: bool | None) -> str:
    return "Unknown" if value is None else "Yes" if value else "No"


def _disposition(value: int | None) -> str:
    if value is None:
        return "Unknown"
    name = REQUEST_DISPOSITIONS.get(value & REQDISP_MASK, "Unrecognised")
    pending = ", PendingFirst" if value & REQDISP_PENDINGFIRST else ""
    return f"{name}{pending} (0x{value:08x})"
