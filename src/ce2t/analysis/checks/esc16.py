from __future__ import annotations

import hashlib
from textwrap import indent

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.esc6 import ca_admits, san_templates
from ce2t.analysis.checks.esc9 import SID_SAN_NOTE, UNVERIFIED_BINDING_REASON
from ce2t.analysis.checks.evidence_labels import principal_labels
from ce2t.analysis.checks.template_exposure import low_privileged_principals
from ce2t.models import CollectionSnapshot, Evidence, ExploitabilityStatus, Finding
from ce2t.models.constants import SZOID_NTDS_CA_SECURITY_EXT


class ESC16Check(BaseCheck):
    esc_id = "ESC16"
    name = "CA omits the requester SID security extension from every certificate"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        principals = low_privileged_principals(snapshot)
        for authority in sorted(
            snapshot.certificate_authorities,
            key=lambda candidate: (candidate.name.casefold(), candidate.stable_id),
        ):
            policy = authority.service_policy
            # An uncollected DisableExtensionList cannot establish the condition.
            if policy is None or not policy.omits_security_extension():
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
            fingerprint = hashlib.sha256(f"ESC16|{authority.stable_id}".encode()).hexdigest()
            evidence = (
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name=f"PolicyModules\\{policy.policy_module}\\DisableExtensionList",
                    observed_value=f"{', '.join(policy.disabled_extensions or ())}; "
                    f"source={sources.get('disabled_extensions', '<unspecified>')}",
                    expected_secure_value=f"{SZOID_NTDS_CA_SECURITY_EXT} not listed",
                    explanation=(
                        "The CA strips the szOID_NTDS_CA_SECURITY_EXT requester SID from "
                        "certificates issued from every template, so domain controllers can "
                        "only map them by UPN or DNS name."
                    ),
                ),
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name="certificateTemplates (low-privileged authentication paths)",
                    observed_value="\n".join(
                        f"{template.name}:\n{indent(principal_labels(enrollers), '  ')}"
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
            )
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title=(
                        "ESC16: CA omits SID security extension on authentication templates"
                        if escalates
                        else "ESC16 (precondition): CA omits SID security extension"
                    ),
                    severity="high" if escalates else "medium",
                    confidence="medium",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason=UNVERIFIED_BINDING_REASON,
                    affected_object=authority.name,
                    affected_reference=authority.distinguished_name,
                    description=(
                        "The CA disables the requester SID security extension for every "
                        "certificate it issues, and a low-privileged principal can enroll in "
                        "an authentication-capable template it publishes. As with ESC9, an "
                        "actor with write access to an enrollable account's userPrincipalName "
                        "can make the certificate map to another identity. " + SID_SAN_NOTE
                        + " Because this CA strips the extension CA-wide, nothing "
                        "contradicts a SAN URI SID on any template it publishes; delivering "
                        "that SAN needs an ESC1-capable template or this CA honouring the "
                        "SAN request attribute (ESC6). "
                        if escalates
                        else "The CA disables the requester SID security extension for every "
                        "certificate it issues, but no low-privileged automatic-issuance path "
                        "to an authentication-capable template was found. Any such template "
                        "published later becomes abusable. "
                    )
                    + UNVERIFIED_BINDING_REASON,
                    remediation=(
                        f"Remove {SZOID_NTDS_CA_SECURITY_EXT} from DisableExtensionList "
                        "(certutil -config <CA> -setreg policy\\DisableExtensionList "
                        f"-{SZOID_NTDS_CA_SECURITY_EXT}) and restart CertSvc. Set "
                        "StrongCertificateBindingEnforcement to 2 on every domain controller."
                    ),
                    evidence=evidence,
                    prerequisites=(
                        "The actor controls, or can write the userPrincipalName of, an account "
                        "that can enroll at the CA in an authentication-capable template",
                        "The CA issues the request without manager approval",
                        "Either domain controllers do not enforce strong certificate binding "
                        "(StrongCertificateBindingEnforcement below 2) or Schannel UPN mapping "
                        "is enabled; or, under full enforcement, the request carries the victim "
                        "SID in a SAN URI (ESC1-capable template, or this CA's SAN request "
                        "attribute, ESC6)",
                    ),
                    exploit_module="exploit/esc16",
                )
            )
        return findings
