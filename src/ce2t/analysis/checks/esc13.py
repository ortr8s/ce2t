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
    PKIObject,
    Principal,
    ReferenceRole,
)
from ce2t.models.constants import APPLICATION_POLICY_ATTRIBUTE, EXTENDED_KEY_USAGE_ATTRIBUTE


class ESC13Check(BaseCheck):
    esc_id = "ESC13"
    name = "Issuance policy linked to a group on an enrollable authentication template"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        links: dict[str, list[PKIObject]] = {}
        for item in snapshot.pki_objects:
            if item.oid and item.group_link_dn:
                links.setdefault(item.oid, []).append(item)
        if not links:
            return []
        groups = {
            principal.distinguished_name.casefold(): principal
            for principal in snapshot.principals
            if principal.distinguished_name
        }

        findings: list[Finding] = []
        for template in snapshot.certificate_templates:
            descriptor = template.security_descriptor
            authorities = publishing_authorities(snapshot, template.stable_id)
            if not authorities or descriptor is None:
                continue
            publication_names = tuple(authority.name for authority in authorities)
            linked = [
                (policy, groups.get(policy.group_link_dn.casefold()))
                for oid in template.issuance_policy_oids
                for policy in links.get(oid, ())
            ]
            enrollers = low_privileged_enrollers(snapshot, descriptor)
            conditions = (
                bool(linked),
                template.client_authentication_enabled() or template.has_no_eku(),
                not template.requires_manager_approval(),
                not template.requires_authorized_signatures(),
                bool(enrollers),
            )
            if not all(conditions):
                continue

            privileged = any(group is not None and group.privileged for _, group in linked)
            group_names = ", ".join(_group_label(policy, group) for policy, group in linked)
            fingerprint = hashlib.sha256(f"ESC13|{template.stable_id}".encode()).hexdigest()
            evidence = (
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="msPKI-Certificate-Policy",
                    observed_value=",\n".join(template.issuance_policy_oids),
                    expected_secure_value="No issuance policy linked to a group",
                    explanation="Issued certificates carry the listed issuance policies.",
                ),
                *(
                    Evidence(
                        source_dn=policy.distinguished_name,
                        attribute_name="msDS-OIDToGroupLink",
                        observed_value=f"{policy.oid} -> {_group_label(policy, group)}",
                        expected_secure_value="No group link on an enrollable issuance policy",
                        explanation=(
                            "Domain controllers add the linked group to the logon token of "
                            "anyone authenticating with a certificate carrying this policy."
                        ),
                    )
                    for policy, group in linked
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
                    title="ESC13: Issuance policy linked to a group on authentication template",
                    severity="critical" if privileged else "high",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=template.name,
                    affected_reference=template.distinguished_name,
                    description=(
                        "A low-privileged enrollee can obtain an authentication-capable "
                        "certificate whose issuance policy is linked to a group through "
                        f"msDS-OIDToGroupLink ({group_names}). Authenticating with that "
                        "certificate adds the group to the logon token, granting its "
                        "privileges without directory membership."
                    ),
                    remediation=(
                        "Remove the msDS-OIDToGroupLink from the issuance policy, or remove the "
                        "policy from the template and restrict enrollment to the principals "
                        "meant to hold the linked group's privileges."
                    ),
                    evidence=evidence,
                    prerequisites=(
                        "Template remains published on an enterprise CA",
                        "The requester can enroll",
                        "The linked group is a universal group whose rights are worth abusing",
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


def _group_label(policy: PKIObject, group: Principal | None) -> str:
    return group.name if group is not None else policy.group_link_dn
