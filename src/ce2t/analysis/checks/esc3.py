from __future__ import annotations

import hashlib
from typing import cast

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.evidence_labels import policy_labels, principal_labels
from ce2t.analysis.template_exposure import (
    low_privileged_enrollers,
    published_ca_ids,
    shared_low_privileged_enrollers,
)
from ce2t.models import (
    CertificateTemplate,
    CollectionSnapshot,
    Evidence,
    ExploitabilityStatus,
    Finding,
    Principal,
    SecurityDescriptor,
)
from ce2t.models.constants import (
    APPLICATION_POLICY_ATTRIBUTE,
    CERTIFICATE_REQUEST_AGENT_OID,
    ENROLLMENT_FLAG_ATTRIBUTE,
    EXTENDED_KEY_USAGE_ATTRIBUTE,
    RA_APPLICATION_POLICIES_ATTRIBUTE,
    RA_SIGNATURE_ATTRIBUTE,
    TEMPLATE_SCHEMA_VERSION_ATTRIBUTE,
)

ESC3_TARGET_ATTRIBUTE = "EnrollOnBehalfOf target template"


class ESC3Check(BaseCheck):
    esc_id = "ESC3"
    name = "Misconfigured certificate request agent chain"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        authorities = {
            authority.stable_id: authority for authority in snapshot.certificate_authorities
        }
        for source in snapshot.certificate_templates:
            source_descriptor = source.security_descriptor
            source_ca_ids = published_ca_ids(snapshot, source.stable_id)
            if (
                source_descriptor is None
                or not source_ca_ids
                or not source.certificate_request_agent_enabled()
                or source.requires_manager_approval()
                or source.requires_authorized_signatures()
            ):
                continue

            for target in snapshot.certificate_templates:
                common_ca_ids = source_ca_ids & published_ca_ids(snapshot, target.stable_id)
                shared_enrollers = shared_low_privileged_enrollers(snapshot, source, target)
                if (
                    not common_ca_ids
                    or not shared_enrollers
                    or not _accepts_enrollment_agent(target, source)
                ):
                    continue

                common_ca_names = tuple(
                    sorted(
                        authorities[ca_id].name for ca_id in common_ca_ids if ca_id in authorities
                    )
                )
                if not common_ca_names:
                    continue
                findings.append(
                    _finding(snapshot, source, target, common_ca_names, shared_enrollers)
                )
        return findings


def _accepts_enrollment_agent(target: CertificateTemplate, source: CertificateTemplate) -> bool:
    if target.security_descriptor is None or target.requires_manager_approval():
        return False
    if not (target.client_authentication_enabled() or target.has_no_eku()):
        return False
    if target.schema_version == 1:
        return True
    if target.schema_version not in {2, 3, 4} or source.any_purpose_eku():
        return False
    return (
        target.requires_authorized_signatures()
        and CERTIFICATE_REQUEST_AGENT_OID in target.ra_application_policy_oids
    )


def _finding(
    snapshot: CollectionSnapshot,
    source: CertificateTemplate,
    target: CertificateTemplate,
    common_ca_names: tuple[str, ...],
    shared_enrollers: tuple[Principal, ...],
) -> Finding:
    source_enrollers = low_privileged_enrollers(
        snapshot, cast(SecurityDescriptor, source.security_descriptor)
    )
    target_enrollers = low_privileged_enrollers(
        snapshot, cast(SecurityDescriptor, target.security_descriptor)
    )
    enroller_names = tuple(
        sorted({f"{principal.name} ({principal.sid})" for principal in shared_enrollers})
    )
    fingerprint = hashlib.sha256(f"ESC3|{source.stable_id}|{target.stable_id}".encode()).hexdigest()
    finding_id = f"{snapshot.scan_id}-{fingerprint[:12]}"
    target_policy = target.effective_application_policy_oids()
    target_policy_evidence = policy_labels(target_policy) if target_policy else "<none>"
    return Finding(
        id=finding_id,
        fingerprint=fingerprint,
        scan_id=snapshot.scan_id,
        esc_id="ESC3",
        title="ESC3: Enrollment-agent impersonation path",
        severity="critical",
        confidence="medium",
        exploitability=ExploitabilityStatus.UNKNOWN,
        exploitability_reason="Current-actor and CA restriction evaluation has not run",
        affected_object=f"{source.display_name} -> {target.display_name}",
        affected_reference=source.distinguished_name,
        description=(
            "A low-privileged principal can enroll in a Certificate Request Agent template "
            "and a compatible authentication-capable target template published on the same "
            "enterprise CA. CA service enrollment rights and enrollment-agent restrictions "
            "require separate confirmation."
        ),
        remediation=(
            "Remove broad enrollment from the request-agent template, require manager approval, "
            "or unpublish it. Restrict enrollment-agent scope on the CA and review authorized-"
            "signature requirements on the target template."
        ),
        evidence=(
            Evidence(
                source_dn=source.distinguished_name,
                attribute_name=f"{EXTENDED_KEY_USAGE_ATTRIBUTE} / {APPLICATION_POLICY_ATTRIBUTE}",
                observed_value=policy_labels(source.effective_application_policy_oids()),
                expected_secure_value="Certificate Request Agent policy absent",
                explanation="The source template issues enrollment-agent certificates.",
            ),
            Evidence(
                source_dn=source.distinguished_name,
                attribute_name=ENROLLMENT_FLAG_ATTRIBUTE,
                observed_value=f"0x{source.enrollment_flags:08x}",
                expected_secure_value="Manager approval required",
                explanation="Source-template requests do not require manager approval.",
            ),
            Evidence(
                source_dn=source.distinguished_name,
                attribute_name=RA_SIGNATURE_ATTRIBUTE,
                observed_value=str(source.authorized_signatures_required),
                expected_secure_value="At least one authorized signature",
                explanation="The source template requires no enrollment-agent signature.",
            ),
            Evidence(
                source_dn=source.distinguished_name,
                attribute_name="nTSecurityDescriptor",
                observed_value=principal_labels(source_enrollers),
                expected_secure_value="Enrollment limited to trusted enrollment agents",
                explanation="A low-privileged principal or group can enroll in the source.",
            ),
            Evidence(
                source_dn=target.distinguished_name,
                attribute_name=ESC3_TARGET_ATTRIBUTE,
                observed_value=target.display_name,
                expected_secure_value="No compatible on-behalf-of target",
                explanation="This template is a compatible enrollment-on-behalf-of target.",
            ),
            Evidence(
                source_dn=target.distinguished_name,
                attribute_name=ENROLLMENT_FLAG_ATTRIBUTE,
                observed_value=f"0x{target.enrollment_flags:08x}",
                expected_secure_value="Manager approval required",
                explanation="Target-template requests do not require manager approval.",
            ),
            Evidence(
                source_dn=target.distinguished_name,
                attribute_name=f"{TEMPLATE_SCHEMA_VERSION_ATTRIBUTE} / {RA_SIGNATURE_ATTRIBUTE}",
                observed_value=(
                    f"schema={target.schema_version}\n"
                    f"signatures={target.authorized_signatures_required}"
                ),
                expected_secure_value="No enrollment-agent issuance path",
                explanation="The target's schema and signature settings permit this agent path.",
            ),
            Evidence(
                source_dn=target.distinguished_name,
                attribute_name=RA_APPLICATION_POLICIES_ATTRIBUTE,
                observed_value=(
                    policy_labels(target.ra_application_policy_oids)
                    if target.ra_application_policy_oids
                    else "<not applicable to schema version 1>"
                ),
                expected_secure_value="Required agent policy does not match the source",
                explanation="The target accepts the source agent policy, or uses schema version 1.",
            ),
            Evidence(
                source_dn=target.distinguished_name,
                attribute_name=f"{EXTENDED_KEY_USAGE_ATTRIBUTE} / {APPLICATION_POLICY_ATTRIBUTE}",
                observed_value=target_policy_evidence,
                expected_secure_value="No authentication-capable certificate purpose",
                explanation=(
                    "The target certificate can authenticate a represented principal."
                    if target_policy
                    else "An unconstrained-purpose target can be used for authentication."
                ),
            ),
            Evidence(
                source_dn=target.distinguished_name,
                attribute_name="nTSecurityDescriptor",
                observed_value=principal_labels(target_enrollers),
                expected_secure_value="Enrollment limited to trusted principals",
                explanation="A low-privileged principal or group can enroll in the target.",
            ),
            Evidence(
                source_dn=source.distinguished_name,
                attribute_name="certificateTemplates (shared CA publication)",
                observed_value=",\n".join(common_ca_names),
                expected_secure_value="Source and target not published by the same CA",
                explanation="At least one enterprise CA publishes both templates.",
            ),
            Evidence(
                source_dn=source.distinguished_name,
                attribute_name="effective low-privileged enrollers",
                observed_value=",\n".join(enroller_names),
                expected_secure_value="No low-privileged principal can enroll in both templates",
                explanation="A known low-privileged principal has both template enrollment paths.",
            ),
        ),
        prerequisites=(
            "The shared enterprise CA grants the requester CA-level enrollment rights",
            "CA enrollment-agent restrictions let the agent represent a subject on the "
            "target template",
            "The represented principal has attributes required by the target template",
            "The authentication service accepts the issued certificate's identity mapping",
        ),
        exploit_module="exploit/esc3",
    )
