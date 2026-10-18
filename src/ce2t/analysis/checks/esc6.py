from __future__ import annotations

import hashlib
from textwrap import indent

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.ca_policy_access import ca_enrollment_access
from ce2t.analysis.checks.evidence_labels import principal_labels
from ce2t.analysis.checks.template_exposure import low_privileged_principals, published_ca_ids
from ce2t.models import (
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    Evidence,
    ExploitabilityStatus,
    Finding,
)


class ESC6Check(BaseCheck):
    esc_id = "ESC6"
    name = "CA honours requester-supplied subject alternative names"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        principals = low_privileged_principals(snapshot)
        for authority in sorted(
            snapshot.certificate_authorities,
            key=lambda candidate: (candidate.name.casefold(), candidate.stable_id),
        ):
            policy = authority.service_policy
            # Unknown EditFlags or a custom policy module cannot establish the condition.
            if policy is None or not policy.uses_default_policy_module():
                continue
            if not policy.allows_requester_san():
                continue
            exposed = []
            for template in san_templates(snapshot, authority):
                descriptor = template.security_descriptor
                enrollers = tuple(
                    principal
                    for principal in principals
                    if descriptor is not None
                    and descriptor.can_enroll(principal.token_sids)
                    and ca_admits(authority, principal.token_sids) is not False
                )
                if enrollers:
                    exposed.append((template, enrollers))
            escalates = bool(exposed) and not policy.requires_pending_approval()
            sources = dict(policy.field_sources)
            fingerprint = hashlib.sha256(f"ESC6|{authority.stable_id}".encode()).hexdigest()
            disposition = (
                f"0x{policy.request_disposition:08x}"
                if policy.request_disposition is not None
                else "<not collected>"
            )
            evidence = (
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name=f"PolicyModules\\{policy.policy_module}\\EditFlags",
                    observed_value=f"0x{policy.edit_flags or 0:08x}; "
                    f"source={sources.get('edit_flags', '<unspecified>')}",
                    expected_secure_value="EDITF_ATTRIBUTESUBJECTALTNAME2 (0x00040000) unset",
                    explanation=(
                        "The CA adds a subject alternative name supplied in the request "
                        "attributes to certificates issued from any template, so the "
                        "requester chooses the identity the certificate maps to."
                    ),
                ),
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name="certificateTemplates (low-privileged authentication paths)",
                    observed_value="\n".join(
                        f"{template.name}"
                        f"{' [no SID extension]' if template.no_security_extension() else ''}:\n"
                        f"{indent(principal_labels(enrollers), '  ')}"
                        for template, enrollers in exposed
                    )
                    or "<none>",
                    expected_secure_value="No low-privileged authentication-template enrollment",
                    explanation=(
                        "Published authentication-capable templates without manager approval "
                        "or authorized signatures, enrollable by low-privileged principals that "
                        "the CA service ACL does not deny."
                    ),
                ),
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name=f"PolicyModules\\{policy.policy_module}\\RequestDisposition",
                    observed_value=disposition,
                    expected_secure_value="Pending/manual approval while the flag is set",
                    explanation="CA-wide pending approval prevents automatic issuance.",
                ),
            )
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title=(
                        "ESC6: CA accepts requester-supplied SAN on authentication templates"
                        if escalates
                        else "ESC6 (precondition): CA accepts requester-supplied SAN"
                    ),
                    severity="high" if escalates else "medium",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=authority.name,
                    affected_reference=authority.distinguished_name,
                    description=(
                        "EDITF_ATTRIBUTESUBJECTALTNAME2 is set on the CA and a low-privileged "
                        "principal can enroll in an authentication-capable template it "
                        "publishes. The requester can name another identity in the subject "
                        "alternative name, as with ESC1."
                        if escalates
                        else "EDITF_ATTRIBUTESUBJECTALTNAME2 is set on the CA, but no "
                        "low-privileged automatic-issuance path to an authentication-capable "
                        "template was found. Any such template published later becomes "
                        "abusable."
                    ),
                    remediation=(
                        "Clear the flag (certutil -config <CA> -setreg "
                        "policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2) and restart "
                        "CertSvc. Keep the SID security extension enabled and enforce strong "
                        "certificate mapping on domain controllers."
                    ),
                    evidence=evidence,
                    prerequisites=(
                        "The actor can enroll at the CA in an authentication-capable template",
                        "The CA issues the request without manager approval",
                        "The issued certificate omits the requester's SID extension, or domain "
                        "controllers accept weak certificate mapping",
                    ),
                    exploit_module="exploit/esc6",
                )
            )
        return findings


def san_templates(
    snapshot: CollectionSnapshot, authority: CertificateAuthority
) -> tuple[CertificateTemplate, ...]:
    """Templates on this CA that authenticate (or have no EKU) and issue without approval."""
    return tuple(
        template
        for template in sorted(snapshot.certificate_templates, key=lambda item: item.name)
        if authority.stable_id in published_ca_ids(snapshot, template.stable_id)
        and (template.client_authentication_enabled() or template.has_no_eku())
        and not template.requires_manager_approval()
        and not template.requires_authorized_signatures()
    )


def ca_admits(authority: CertificateAuthority, token: frozenset[str]) -> bool | None:
    policy = authority.service_policy
    if policy is None or policy.security is None:
        return None
    try:
        return ca_enrollment_access(policy.security, token)
    except (ValueError, UnicodeError):
        return None
