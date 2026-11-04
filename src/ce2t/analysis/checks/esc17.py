from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.evidence_labels import policy_labels, principal_labels
from ce2t.analysis.checks.template_exposure import (
    low_privileged_enrollers,
    published_ca_names,
)
from ce2t.models import CollectionSnapshot, Evidence, ExploitabilityStatus, Finding
from ce2t.models.constants import (
    APPLICATION_POLICY_ATTRIBUTE,
    CERTIFICATE_NAME_FLAG_ATTRIBUTE,
    ENROLLMENT_FLAG_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
    RA_SIGNATURE_ATTRIBUTE,
)

INTERCEPTION_PREREQUISITE = (
    "impersonating a server also requires a network position to intercept its clients"
)


class ESC17Check(BaseCheck):
    esc_id = "ESC17"
    name = "Enrollee-supplied subject with server authentication capability"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for template in snapshot.certificate_templates:
            descriptor = template.security_descriptor
            publication_names = published_ca_names(snapshot, template.stable_id)
            if not publication_names or descriptor is None:
                continue
            enrollers = low_privileged_enrollers(snapshot, descriptor)
            conditions = (
                template.enrollee_supplies_subject(),
                template.server_authentication_enabled(),
                not template.requires_manager_approval(),
                not template.requires_authorized_signatures(),
                bool(enrollers),
            )
            if not all(conditions):
                continue

            fingerprint = hashlib.sha256(f"ESC17|{template.stable_id}".encode()).hexdigest()
            evidence = (
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=CERTIFICATE_NAME_FLAG_ATTRIBUTE,
                    observed_value=f"0x{template.name_flags:08x}",
                    expected_secure_value="CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT unset",
                    explanation="The requester can supply any DNS name as the certificate subject.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=(
                        f"{EXTENDED_KEY_USAGE_ATTRIBUTE} / {APPLICATION_POLICY_ATTRIBUTE}"
                    ),
                    observed_value=policy_labels(template.effective_application_policy_oids())
                    or "<none>",
                    expected_secure_value="No server-authentication-capable policy",
                    explanation=(
                        "Server Authentication, Any Purpose, or no EKU lets the issued "
                        "certificate authenticate a TLS server."
                    ),
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=ENROLLMENT_FLAG_ATTRIBUTE,
                    observed_value=f"0x{template.enrollment_flags:08x}",
                    expected_secure_value="Manager approval required",
                    explanation="Requests do not require certificate-manager approval.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=RA_SIGNATURE_ATTRIBUTE,
                    observed_value=str(template.authorized_signatures_required),
                    expected_secure_value="At least one authorized signature",
                    explanation="No authorized enrollment-agent signature is required.",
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
                    title="ESC17: Enrollee-supplied subject on server authentication template",
                    severity="high",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=template.display_name,
                    affected_reference=template.distinguished_name,
                    description=(
                        "A low-privileged enrollee can obtain a server authentication "
                        "certificate for any DNS name, trusted by domain members through the "
                        "enterprise CA. With a position to intercept traffic, the certificate "
                        "allows impersonating TLS services such as HTTPS WSUS to deliver "
                        "malicious updates or capture and relay client authentication."
                    ),
                    remediation=(
                        "Build the subject from Active Directory information instead of the "
                        "request, restrict enrollment to the servers that need the template, "
                        "or require certificate-manager approval."
                    ),
                    evidence=evidence,
                    prerequisites=(
                        "Template remains published on an enterprise CA",
                        "The requester can enroll",
                        "A valuable TLS service is reachable and its clients can be intercepted",
                    ),
                    exploit_module="exploit/esc17",
                )
            )
        return findings
