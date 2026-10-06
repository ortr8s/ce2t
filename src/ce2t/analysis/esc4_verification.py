from __future__ import annotations

from dataclasses import replace

from ce2t.analysis.acl_analyzer import ACLAnalyzer
from ce2t.analysis.checks.template_exposure import published_ca_ids
from ce2t.enumeration.ca_policy import ca_enrollment_access
from ce2t.models import CertificateTemplate, CollectionSnapshot, Evidence, Finding
from ce2t.models.constants import WRITE_DACL
from ce2t.models.finding import ExploitabilityStatus as Status


def evaluate_esc4_path(
    finding: Finding,
    snapshot: CollectionSnapshot,
    template: CertificateTemplate,
    rights: tuple[str, ...],
) -> Finding:
    actor = snapshot.current_principal
    prefix = f"{actor.name} can control the template via {', '.join(rights)}"
    if not snapshot.complete:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason=prefix + "; incomplete directory/token evidence",
        )
    descriptor = template.security_descriptor
    if descriptor is None or not descriptor.access_evidence_complete:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason=prefix + "; complete template ACL evidence is unavailable",
        )

    # WriteOwner alone does not bypass OWNER RIGHTS ACEs. Evaluate the resulting
    # ownership in memory before claiming that the actor could rewrite the DACL.
    rewrite_acl = ACLAnalyzer.has_write_dacl(descriptor, actor)
    if not rewrite_acl and ACLAnalyzer.has_write_owner(descriptor, actor):
        rewrite_acl = replace(descriptor, owner_sid=actor.sid).has_access(
            actor.token_sids, WRITE_DACL
        )
    enrollment = rewrite_acl or descriptor.can_enroll(actor.token_sids)
    configure = rewrite_acl or ACLAnalyzer.has_write_property(descriptor, actor)
    narrow = "WriteProperty (msPKI-Certificate-Name-Flag -> ESC1)" in rights
    template_permits = enrollment and (configure or narrow)
    if not enrollment:
        template_reason = (
            "Template enrollment denied; available control cannot establish enrollment"
        )
    elif not (configure or narrow):
        template_reason = "Available control cannot establish the supported ESC4 -> ESC1 settings"
    else:
        template_reason = (
            "Actor can establish issuance settings and template enrollment by rewriting the DACL"
            if rewrite_acl
            else "Actor can establish ESC1 issuance settings and already has template enrollment"
        )
    evidence = [
        Evidence(
            source_dn=template.distinguished_name,
            attribute_name="ESC4 downstream template capabilities",
            observed_value=f"rewrite_dacl={rewrite_acl}; configure_issuance={configure or narrow}; "
            f"template_enrollment={enrollment}",
            expected_secure_value="Actor cannot establish an issuance path",
            explanation=template_reason + "; hypothetical permissions only, no changes performed",
        )
    ]
    decisions: list[tuple[Status, str]] = []
    published = published_ca_ids(snapshot, template.stable_id)
    for ca in sorted(snapshot.certificate_authorities, key=lambda item: item.stable_id):
        if ca.stable_id not in published:
            continue
        policy = ca.service_policy
        status = Status.UNKNOWN
        reason = "CA service enrollment and issuance policy have not been verified"
        if not template_permits:
            status, reason = Status.NOT_EXPLOITABLE, template_reason
        elif policy is not None:
            try:
                permitted = (
                    ca_enrollment_access(policy.security, actor.token_sids)
                    if policy.security is not None
                    else None
                )
                if permitted is False:
                    status, reason = Status.NOT_EXPLOITABLE, "CA service ACL denies enrollment"
                elif policy.policy_module != "CertificateAuthority_MicrosoftDefault.Policy":
                    reason = "CA issuance policy is unavailable or custom"
                elif policy.request_disposition is not None and policy.request_disposition & 0x100:
                    status, reason = Status.NOT_EXPLOITABLE, "CA requires pending/manual approval"
                elif permitted is None:
                    reason = "CA service enrollment rights could not be established"
                elif policy.request_disposition is None:
                    reason = "CA request disposition is unavailable"
                elif policy.request_disposition & 0xFF != 1:
                    reason = "CA request disposition is not confirmed automatic issuance"
                else:
                    status, reason = (
                        Status.EXPLOITABLE,
                        ("CA enrollment permitted and default policy allows automatic issuance"),
                    )
            except (ValueError, UnicodeError):
                reason = "Malformed or unsupported CA security; enrollment remains unknown"
        decisions.append((status, f"{ca.name}: {reason}"))
        source = (
            dict(policy.field_sources).get("security", "unspecified") if policy else "unavailable"
        )
        evidence.append(
            Evidence(
                source_dn=ca.distinguished_name,
                attribute_name="ESC4 downstream CA policy",
                observed_value=f"{status.value}; actor={actor.sid}; template={template.name}; "
                f"security_source={source}",
                expected_secure_value="CA enrollment or issuance policy blocks the path",
                explanation=reason,
            )
        )
    statuses = {status for status, _ in decisions}
    status = (
        Status.EXPLOITABLE
        if Status.EXPLOITABLE in statuses
        else Status.UNKNOWN
        if not statuses or Status.UNKNOWN in statuses
        else Status.NOT_EXPLOITABLE
    )
    return replace(
        finding,
        exploitability=status,
        exploitability_reason=prefix
        + "; "
        + template_reason
        + "; "
        + "; ".join(reason for _, reason in decisions)
        + ". Scope: supported ESC4 -> ESC1 template/CA configuration path only. "
        "Template changes, certificate issuance, and authentication were not attempted; "
        "certificate trust and identity mapping remain unverified.",
        evidence=finding.evidence + tuple(evidence),
    )
