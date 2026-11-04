from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.evidence_labels import policy_labels, principal_labels
from ce2t.analysis.checks.template_exposure import (
    low_privileged_enrollers,
    publishing_authorities,
)
from ce2t.models import (
    CollectionSnapshot,
    Evidence,
    ExploitabilityStatus,
    ExploitPath,
    Finding,
    ObjectReference,
    ReferenceRole,
)
from ce2t.models.constants import (
    APPLICATION_POLICY_ATTRIBUTE,
    CERTIFICATE_NAME_FLAG_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
    TEMPLATE_SCHEMA_VERSION_ATTRIBUTE,
)

UNVERIFIED_PATCH_REASON = (
    "The CA's CVE-2024-49019 patch level (November 2024 security update) is not collected; "
    "an updated CA ignores requester-supplied application policies on schema version 1 "
    "templates."
)


class ESC15Check(BaseCheck):
    esc_id = "ESC15"
    name = "Schema version 1 template accepts requester-supplied application policies"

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
                template.schema_version == 1,
                template.enrollee_supplies_subject(),
                not template.requires_manager_approval(),
                not template.requires_authorized_signatures(),
                bool(enrollers),
            )
            if not all(conditions):
                continue

            fingerprint = hashlib.sha256(f"ESC15|{template.stable_id}".encode()).hexdigest()
            evidence = (
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=TEMPLATE_SCHEMA_VERSION_ATTRIBUTE,
                    observed_value=str(template.schema_version),
                    expected_secure_value="2 or higher",
                    explanation=(
                        "An unpatched CA copies an Application Policies extension supplied in "
                        "the request into certificates issued from version 1 templates."
                    ),
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=CERTIFICATE_NAME_FLAG_ATTRIBUTE,
                    observed_value=f"0x{template.name_flags:08x}",
                    expected_secure_value="CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT unset",
                    explanation="The requester can supply certificate subject information.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name=(
                        f"{EXTENDED_KEY_USAGE_ATTRIBUTE} / {APPLICATION_POLICY_ATTRIBUTE}"
                    ),
                    observed_value=policy_labels(template.effective_application_policy_oids())
                    or "<none>",
                    expected_secure_value="Template policies enforced by the CA",
                    explanation=(
                        "Injected application policies such as Client Authentication or "
                        "Certificate Request Agent take precedence over these EKUs."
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
            )
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title="ESC15: Enrollee-supplied subject on schema version 1 template",
                    severity="high",
                    confidence="medium",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason=UNVERIFIED_PATCH_REASON,
                    affected_object=template.display_name,
                    affected_reference=template.distinguished_name,
                    description=(
                        "A low-privileged enrollee can supply the subject of a certificate "
                        "issued from a schema version 1 template. On a CA without the "
                        "CVE-2024-49019 fix, an Application Policies extension in the request "
                        "is copied into the certificate and overrides the template EKUs: "
                        "Client Authentication allows Schannel authentication as any supplied "
                        "identity, and Certificate Request Agent allows enrollment on behalf "
                        "of other users. " + UNVERIFIED_PATCH_REASON
                    ),
                    remediation=(
                        "Install the November 2024 security update on every CA, replace the "
                        "template with a duplicated (schema version 2 or higher) template, "
                        "and disable enrollee-supplied subject information or restrict "
                        "enrollment to trusted principals."
                    ),
                    evidence=evidence,
                    prerequisites=(
                        "Template remains published on an enterprise CA",
                        "The requester can enroll",
                        "The publishing CA lacks the CVE-2024-49019 security update",
                    ),
                    exploit_module="exploit/esc15",
                    # One path per publishing CA: each is independently requestable.
                    related=tuple(
                        ExploitPath(
                            references=(
                                ObjectReference(
                                    role=ReferenceRole.TEMPLATE,
                                    stable_id=template.stable_id,
                                    name=template.name,
                                    distinguished_name=template.distinguished_name,
                                ),
                                ObjectReference(
                                    role=ReferenceRole.ISSUING_CA,
                                    stable_id=authority.stable_id,
                                    name=authority.name,
                                    distinguished_name=authority.distinguished_name,
                                ),
                            )
                        )
                        for authority in authorities
                    ),
                )
            )
        return findings
