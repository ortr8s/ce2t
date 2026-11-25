from __future__ import annotations

import hashlib
from textwrap import indent

from ce2t.analysis.acl_analyzer import ACLAnalyzer
from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.evidence_labels import owner_label, policy_labels
from ce2t.analysis.template_exposure import (
    low_privileged_principals,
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


class ESC4Check(BaseCheck):
    esc_id = "ESC4"
    name = "Low-privileged control of certificate templates"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        principals = low_privileged_principals(snapshot)
        for template in snapshot.certificate_templates:
            descriptor = template.security_descriptor
            if descriptor is None or not descriptor.access_evidence_complete:
                continue
            paths = [
                (principal, rights)
                for principal in principals
                if (rights := ACLAnalyzer.template_control_rights(template, principal))
            ]
            if not paths:
                continue
            authorities = publishing_authorities(snapshot, template.stable_id)
            publications = tuple(authority.name for authority in authorities)
            fingerprint = hashlib.sha256(f"ESC4|{template.stable_id}".encode()).hexdigest()
            evidence = [
                Evidence(
                    source_dn=template.distinguished_name,
                    attribute_name="nTSecurityDescriptor (effective template control)",
                    observed_value=f"{principal.name} ({principal.sid}): {', '.join(rights)}",
                    expected_secure_value="Template control restricted to trusted administrators",
                    explanation=(
                        "Effective rights evaluated with token memberships, ordered deny/allow "
                        "ACEs, inheritance scope, and owner rights."
                    ),
                )
                for principal, rights in paths
            ]
            policies = policy_labels(template.effective_application_policy_oids()) or "<none>"
            evidence.extend(
                (
                    Evidence(
                        source_dn=template.distinguished_name,
                        attribute_name="nTSecurityDescriptor.Owner",
                        observed_value=(
                            owner_label(snapshot, descriptor.owner_sid)
                            if descriptor.owner_sid
                            else "<none>"
                        ),
                        expected_secure_value="Trusted owner with appropriately restricted rights",
                        explanation="Ownership can permit changing the template DACL.",
                    ),
                    Evidence(
                        source_dn=template.distinguished_name,
                        attribute_name="certificateTemplates",
                        observed_value=",\n".join(publications) or "<unpublished>",
                        expected_secure_value="Unsafe templates unpublished until remediated",
                        explanation=(
                            "Publication is an escalation prerequisite. Unsafe object control "
                            "also exists on unpublished templates."
                        ),
                    ),
                    Evidence(
                        source_dn=template.distinguished_name,
                        attribute_name="template issuance configuration",
                        observed_value=(
                            f"name_flags=0x{template.name_flags & 0xFFFFFFFF:08x}\n"
                            f"enrollment_flags=0x{template.enrollment_flags:08x}\n"
                            f"signatures={template.authorized_signatures_required}\n"
                            f"policies:\n{indent(policies, '  ')}"
                        ),
                        expected_secure_value="Issuance changes restricted to administrators",
                        explanation=(
                            "Existing approval/signature requirements do not remove broad template "
                            "control. The scoped name-flag path requires the other ESC1 template "
                            "conditions and enrollment permission to be present."
                        ),
                    ),
                )
            )
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title="ESC4: Low-privileged certificate template control",
                    severity="high",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=template.name,
                    affected_reference=template.distinguished_name,
                    description=(
                        "A low-privileged principal has template-control permissions that can "
                        "enable weakening issuance settings or permissions. Certificate-based "
                        "escalation depends on publication, enrollment, and CA controls."
                    ),
                    remediation=(
                        "Assign template ownership to trusted administrators and remove unneeded "
                        "WriteDacl, WriteOwner, full-control, and write-property grants. Review "
                        "inherited permissions and unpublish unsafe templates until corrected."
                    ),
                    evidence=tuple(evidence),
                    prerequisites=(
                        "An enterprise CA publishes the template for certificate issuance",
                        "The actor can establish issuance settings and enrollment rights",
                        "CA service permissions and issuance controls permit the request",
                        "The authentication service trusts and maps the resulting certificate",
                    ),
                    exploit_module="exploit/esc4",
                    # The template and the CA publishing it; an unpublished template has
                    # nothing to request from.
                    related=(
                        (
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
                        )
                        if authorities
                        else ()
                    ),
                )
            )
        return findings
