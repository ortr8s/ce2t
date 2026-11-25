from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.evidence_labels import policy_labels, principal_labels
from ce2t.analysis.template_exposure import (
    low_privileged_enrollers,
    publishing_authorities,
)
from ce2t.models import (
    CollectionSnapshot,
    Evidence,
    ExploitabilityStatus,
    Finding,
    ObjectReference,
    ReferenceRole,
)
from ce2t.models.constants import (
    APPLICATION_POLICY_ATTRIBUTE,
    CERTIFICATE_NAME_FLAG_ATTRIBUTE,
    ENROLLMENT_FLAG_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
)

UNVERIFIED_BINDING_REASON = (
    "Domain controller certificate binding (HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc\\"
    "StrongCertificateBindingEnforcement) is not read because it normally requires "
    "administrative rights. The only way to verify this vulnerability exists is to exploit it."
)
# Without the requester SID extension, two mappings reach another identity (MS-PKCA
# 3.1.5.2.1.6). Which one applies depends on the KDC's binding enforcement, neither read here.
SID_SAN_NOTE = (
    "With the security extension absent, two authentication paths exist. Where binding is "
    "below full enforcement the UPN alone maps weakly to the victim. Under full enforcement "
    "the request can also carry the victim's SID in a SAN URI "
    "(tag:microsoft.com,2022-09-14:sid:<SID>): the KDC then treats the UPN weak mapping as "
    "strong when the SID matches, and no conflicting security-extension SID is present to "
    "override it. Supplying that SAN needs the template to allow an enrollee-supplied SAN "
    "(ESC1) or the issuing CA to honour the SAN request attribute (ESC6). cert/request takes "
    "a SID option for this. Issuance alone does not prove the mapping, so confirm with "
    "cert/auth."
)


# How a certificate from this template can come to name another identity (MS-CRTD 2.4).
SUPPLIED_DELIVERY = (
    "The template lets the enrollee supply the subject alternative name, so the request "
    "itself names the victim, and cert/request carries UPN and SID options for it."
)
DIRECTORY_DELIVERY = (
    "The template builds the subject alternative name from the enrolling account's directory "
    "attributes, so an actor with write access to an enrollable account's userPrincipalName "
    "(or dNSHostName) can point it at another identity, enroll, and authenticate as that "
    "identity. This template ignores a supplied name, so the request cannot add a SID URI."
)
NO_DELIVERY = (
    "The template neither accepts a supplied subject alternative name nor builds one from "
    "directory attributes, so its certificates carry no identity for a domain controller to "
    "map to a victim. The absent security extension becomes abusable only if the template "
    "later gains one of those name flags."
)


class ESC9Check(BaseCheck):
    esc_id = "ESC9"
    name = "Authentication template omits the requester SID security extension"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for template in snapshot.certificate_templates:
            descriptor = template.security_descriptor
            authorities = publishing_authorities(snapshot, template.stable_id)
            if not authorities or descriptor is None:
                continue
            publication_names = tuple(authority.name for authority in authorities)
            enrollers = low_privileged_enrollers(snapshot, descriptor)
            conditions = (
                template.no_security_extension(),
                template.client_authentication_enabled() or template.has_no_eku(),
                not template.requires_manager_approval(),
                not template.requires_authorized_signatures(),
                bool(enrollers),
            )
            if not all(conditions):
                continue

            supplied = template.enrollee_supplies_subject()
            from_directory = (
                template.subject_alt_require_upn() or template.subject_alt_require_dns()
            )
            if supplied:
                delivery = SUPPLIED_DELIVERY
            elif from_directory:
                delivery = DIRECTORY_DELIVERY
            else:
                delivery = NO_DELIVERY
            deliverable = supplied or from_directory
            fingerprint = hashlib.sha256(f"ESC9|{template.stable_id}".encode()).hexdigest()
            evidence = (
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=ENROLLMENT_FLAG_ATTRIBUTE,
                    observed_value=f"0x{template.enrollment_flags:08x}",
                    expected_secure_value="CT_FLAG_NO_SECURITY_EXTENSION (0x00080000) unset",
                    explanation=(
                        "Issued certificates omit the szOID_NTDS_CA_SECURITY_EXT requester SID, "
                        "so domain controllers can only map them by UPN or DNS name."
                    ),
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=CERTIFICATE_NAME_FLAG_ATTRIBUTE,
                    # AD stores the flags signed; report the 32-bit value.
                    observed_value=f"0x{template.name_flags & 0xFFFFFFFF:08x}",
                    expected_secure_value="No name flag that lets a certificate name another "
                    "identity",
                    explanation=delivery,
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=(
                        f"{EXTENDED_KEY_USAGE_ATTRIBUTE} / {APPLICATION_POLICY_ATTRIBUTE}"
                    ),
                    observed_value=policy_labels(template.effective_application_policy_oids())
                    or "<none>",
                    expected_secure_value="No authentication-capable policy for this use case",
                    explanation="The issued certificate is usable for authentication.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="nTSecurityDescriptor",
                    observed_value=principal_labels(enrollers),
                    expected_secure_value="Enrollment limited to trusted principals",
                    explanation="A low-privileged principal or group can enroll.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="certificateTemplates",
                    observed_value=",\n".join(publication_names),
                    expected_secure_value="Template not published while unsafe",
                    explanation="At least one enterprise CA publishes the template.",
                ),
            )
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title=(
                        "ESC9: Authentication template without SID security extension"
                        if deliverable
                        else "ESC9 (precondition): Authentication template without SID "
                        "security extension"
                    ),
                    severity="high" if deliverable else "medium",
                    confidence="medium",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason=UNVERIFIED_BINDING_REASON,
                    affected_object=template.name,
                    affected_reference=template.distinguished_name,
                    description=(
                        "A low-privileged principal can enroll in an authentication-capable "
                        "template whose certificates carry no requester SID. "
                        + delivery
                        + (f" {SID_SAN_NOTE}" if deliverable else "")
                    ),
                    remediation=(
                        "Clear CT_FLAG_NO_SECURITY_EXTENSION on the template, and set "
                        "StrongCertificateBindingEnforcement to 2 (full enforcement) on every "
                        "domain controller."
                    ),
                    evidence=evidence,
                    prerequisites=(
                        "Template remains published on an enterprise CA",
                        "The actor controls an account that can enroll"
                        + (
                            ", or can write the userPrincipalName/dNSHostName of one"
                            if from_directory
                            else ""
                        ),
                        "Either domain controllers do not enforce strong certificate binding "
                        "(StrongCertificateBindingEnforcement below 2) or Schannel UPN mapping "
                        "is enabled, or, under full enforcement, the request can carry the "
                        "victim SID in a SAN URI (template allows an enrollee-supplied SAN, "
                        "ESC1, or the CA honours the SAN request attribute, ESC6)",
                    ),
                    exploit_module="cert/request",
                    related=(
                        ObjectReference(
                            role=ReferenceRole.TEMPLATE,
                            stable_id=template.stable_id,
                            name=template.name,
                            distinguished_name=template.distinguished_name,
                        ),
                        *(
                            ObjectReference(
                                role=ReferenceRole.ISSUING_CA,
                                stable_id=authority.stable_id,
                                name=authority.name,
                                distinguished_name=authority.distinguished_name,
                            )
                            for authority in authorities
                        ),
                    ),
                )
            )
        return findings
