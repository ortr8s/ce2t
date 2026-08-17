from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.models import CollectionSnapshot, Evidence, ExploitabilityStatus, Finding
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    BUILTIN_USERS_SID,
    EVERYONE_SID,
)


class ESC1Check(BaseCheck):
    esc_id = "ESC1"
    name = "Enrollee-supplied subject with authentication capability"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        published_ids = {publication.template_id for publication in snapshot.publications}
        ca_names = {ca.stable_id: ca.name for ca in snapshot.certificate_authorities}
        ca_ids_by_template: dict[str, list[str]] = {}
        for publication in snapshot.publications:
            ca_ids_by_template.setdefault(publication.template_id, []).append(publication.ca_id)

        domain_users_sid = f"{snapshot.domain.domain_sid}-513"
        broadly_enrollable = {
            EVERYONE_SID,
            AUTHENTICATED_USERS_SID,
            BUILTIN_USERS_SID,
            domain_users_sid,
        }
        if not snapshot.current_principal.privileged:
            broadly_enrollable.update(snapshot.current_principal.token_sids)

        findings: list[Finding] = []
        for template in snapshot.certificate_templates:
            descriptor = template.security_descriptor
            if template.stable_id not in published_ids or descriptor is None:
                continue
            allowed_sids = descriptor.allowed_enrollment_sids()
            exposed_sids = sorted(allowed_sids & {sid.upper() for sid in broadly_enrollable})
            conditions = (
                template.enrollee_supplies_subject(),
                template.client_authentication_enabled(),
                not template.requires_manager_approval(),
                not template.requires_authorized_signatures(),
                bool(exposed_sids),
            )
            if not all(conditions):
                continue

            current_can_enroll = descriptor.can_enroll(snapshot.current_principal.token_sids)
            exploitability = (
                ExploitabilityStatus.EXPLOITABLE
                if current_can_enroll
                else ExploitabilityStatus.NOT_EXPLOITABLE
            )
            reason = (
                f"{snapshot.current_principal.name} has an effective enrollment path"
                if current_can_enroll
                else f"{snapshot.current_principal.name} has no effective enrollment path"
            )
            publication_names = sorted(
                ca_names[ca_id]
                for ca_id in ca_ids_by_template.get(template.stable_id, [])
                if ca_id in ca_names
            )
            fingerprint = hashlib.sha256(
                f"ESC1|{template.stable_id}".encode()
            ).hexdigest()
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
                    observed_value=", ".join(
                        sorted(set(template.eku_oids) | set(template.application_policy_oids))
                    ),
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
                    observed_value=", ".join(exposed_sids),
                    expected_secure_value="Enrollment limited to trusted principals",
                    explanation="A low-privileged principal or group can enroll.",
                ),
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="certificateTemplates",
                    observed_value=", ".join(publication_names),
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
                    exploitability=exploitability,
                    exploitability_reason=reason,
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
