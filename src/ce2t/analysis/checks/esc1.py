from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.evidence_labels import policy_labels, principal_labels
from ce2t.analysis.checks.template_exposure import (
    low_privileged_enrollment_sids,
    published_ca_names,
)
from ce2t.models import CollectionSnapshot, Evidence, ExploitabilityStatus, Finding


class ESC1Check(BaseCheck):
    esc_id = "ESC1"
    name = "Enrollee-supplied subject with authentication capability"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for template in snapshot.certificate_templates:
            descriptor = template.security_descriptor
            publication_names = published_ca_names(snapshot, template.stable_id)
            if not publication_names or descriptor is None:
                continue
            exposed_sids = low_privileged_enrollment_sids(snapshot, descriptor)
            conditions = (
                template.enrollee_supplies_subject(),
                template.client_authentication_enabled(),
                not template.requires_manager_approval(),
                not template.requires_authorized_signatures(),
                bool(exposed_sids),
            )
            if not all(conditions):
                continue

            fingerprint = hashlib.sha256(f"ESC1|{template.stable_id}".encode()).hexdigest()
            finding_id = f"{snapshot.scan_id}-{fingerprint[:12]}"
            evidence = (
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="msPKI-Certificate-Name-Flag",
                    observed_value=f"0x{template.name_flags:08x}",
                    expected_secure_value="CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT unset",
                    explanation="The requester can supply certificate subject information.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="pKIExtendedKeyUsage / msPKI-Certificate-Application-Policy",
                    observed_value=policy_labels(template.effective_application_policy_oids()),
                    expected_secure_value="No authentication-capable policy for this use case",
                    explanation="The issued certificate is usable for authentication.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="msPKI-Enrollment-Flag",
                    observed_value=f"0x{template.enrollment_flags:08x}",
                    expected_secure_value="Manager approval required",
                    explanation="Requests do not require certificate-manager approval.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="msPKI-RA-Signature",
                    observed_value=str(template.authorized_signatures_required),
                    expected_secure_value="At least one authorized signature",
                    explanation="No authorized enrollment-agent signature is required.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="nTSecurityDescriptor",
                    observed_value=principal_labels(snapshot, exposed_sids),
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
                    id=finding_id,
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title="ESC1: Enrollee-supplied subject on authentication template",
                    severity="critical",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=template.display_name,
                    affected_reference=template.distinguished_name,
                    description=(
                        "A low-privileged enrollee can request an authentication-capable "
                        "certificate while supplying subject information."
                    ),
                    remediation=(
                        "Disable enrollee-supplied subject information or remove broad enrollment "
                        "rights, and require appropriate issuance controls."
                    ),
                    evidence=evidence,
                    prerequisites=(
                        "Template remains published on an enterprise CA",
                        "The requester can enroll",
                        "The target authentication service accepts the issued identity mapping",
                    ),
                    exploit_module="exploit/esc1",
                )
            )
        return findings
