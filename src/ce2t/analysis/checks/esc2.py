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
    ENROLLMENT_FLAG_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
    RA_SIGNATURE_ATTRIBUTE,
)


class ESC2Check(BaseCheck):
    esc_id = "ESC2"
    name = "Broad-purpose certificate template"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for template in snapshot.certificate_templates:
            descriptor = template.security_descriptor
            authorities = publishing_authorities(snapshot, template.stable_id)
            if descriptor is None or not authorities:
                continue
            publication_names = tuple(authority.name for authority in authorities)

            enrollers = low_privileged_enrollers(snapshot, descriptor)
            unrestricted_purpose = template.any_purpose_eku() or template.has_no_eku()
            conditions = (
                unrestricted_purpose,
                not template.requires_manager_approval(),
                not template.requires_authorized_signatures(),
                bool(enrollers),
            )
            if not all(conditions):
                continue

            policies = template.effective_application_policy_oids()
            policy_evidence = policy_labels(policies) if policies else "<none>"
            policy_explanation = (
                "The Any Purpose policy permits unrestricted certificate use."
                if template.any_purpose_eku()
                else "No EKU or application policy constrains the issued certificate's purpose."
            )
            fingerprint = hashlib.sha256(f"ESC2|{template.stable_id}".encode()).hexdigest()
            finding_id = f"{snapshot.scan_id}-{fingerprint[:12]}"
            findings.append(
                Finding(
                    id=finding_id,
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title="ESC2: Broad-purpose certificate template",
                    severity="high",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=template.name,
                    affected_reference=template.distinguished_name,
                    description=(
                        "A low-privileged enrollee can request a certificate whose purpose is "
                        "unrestricted by a specific extended key usage."
                    ),
                    remediation=(
                        "Define only the EKUs required for the template's intended use, remove "
                        "broad enrollment rights, and require appropriate issuance controls."
                    ),
                    evidence=(
                        Evidence(
                            source_dn=template.distinguished_name,
                            attribute_name=(
                                f"{EXTENDED_KEY_USAGE_ATTRIBUTE} / {APPLICATION_POLICY_ATTRIBUTE}"
                            ),
                            observed_value=policy_evidence,
                            expected_secure_value="Purpose-specific EKUs only",
                            explanation=policy_explanation,
                        ),
                        Evidence(
                            source_dn=template.distinguished_name,
                            attribute_name=ENROLLMENT_FLAG_ATTRIBUTE,
                            observed_value=f"0x{template.enrollment_flags:08x}",
                            expected_secure_value="Manager approval required",
                            explanation=(
                                "Requests do not require certificate-manager approval."
                            ),
                        ),
                        Evidence(
                            source_dn=template.distinguished_name,
                            attribute_name=RA_SIGNATURE_ATTRIBUTE,
                            observed_value=str(template.authorized_signatures_required),
                            expected_secure_value="At least one authorized signature",
                            explanation=(
                                "No authorized enrollment-agent signature is required."
                            ),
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
                    ),
                    prerequisites=(
                        "Template remains published on an enterprise CA",
                        "The requester can enroll and the CA accepts the request",
                        "On-behalf-of escalation requires a compatible target template",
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
