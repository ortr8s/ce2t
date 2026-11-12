from __future__ import annotations

from dataclasses import replace

from ce2t.analysis.checks.esc6 import ca_admits, san_templates
from ce2t.models import CollectionSnapshot, Finding
from ce2t.models.finding import ExploitabilityStatus as Status

SCOPE = (
    " Scope: CA configuration and enrollment rights only; certificate issuance and "
    "authentication were not attempted."
)


def assess_esc6(finding: Finding, snapshot: CollectionSnapshot) -> Finding:
    actor = snapshot.current_principal
    authority = next(
        (
            candidate
            for candidate in snapshot.certificate_authorities
            if candidate.distinguished_name.casefold() == finding.affected_reference.casefold()
        ),
        None,
    )
    if not snapshot.complete or authority is None or authority.service_policy is None:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="ESC6 assessment has incomplete directory/token or CA evidence",
        )
    policy = authority.service_policy
    templates = san_templates(snapshot, authority)
    paths = tuple(
        template
        for template in templates
        if template.security_descriptor is not None
        and template.security_descriptor.access_evidence_complete
        and template.security_descriptor.can_enroll(actor.token_sids)
    )
    unresolved = any(
        template.security_descriptor is None
        or not template.security_descriptor.access_evidence_complete
        for template in templates
    )
    enrollment = ca_admits(authority, actor.token_sids)
    names = ", ".join(template.name for template in paths)
    status = Status.UNKNOWN
    if enrollment is False:
        status = Status.NOT_EXPLOITABLE
        reason = f"CA service ACL on {authority.name} denies enrollment to {actor.name}"
    elif policy.requires_pending_approval():
        status = Status.NOT_EXPLOITABLE
        reason = f"{authority.name} policy requires pending/manual approval"
    elif not paths:
        if unresolved:
            reason = "Complete enrollment ACL evidence is unavailable for some templates"
        else:
            status = Status.NOT_EXPLOITABLE
            reason = (
                f"{actor.name} cannot enroll in any authentication-capable template "
                f"published on {authority.name}"
            )
    elif enrollment is None:
        reason = f"CA enrollment rights on {authority.name} could not be established"
    elif not policy.issues_automatically():
        reason = "CA request disposition is not confirmed automatic issuance"
    else:
        status = Status.EXPLOITABLE
        unextended = [template.name for template in paths if template.no_security_extension()]
        reason = (
            f"{actor.name} can enroll in {names} on {authority.name} and supply a subject "
            f"alternative name naming another principal; the CA honours it on any template."
        )
        reason += (
            " Templates omitting the SID security extension, so that no requester SID "
            f"contradicts that name: {', '.join(unextended)}."
            if unextended
            else " Issued certificates embed the requester's SID security extension, so the "
            "mapping also depends on domain controller binding mode (ESC10) or CA-wide "
            "extension suppression (ESC16); neither was assessed."
        )
        reason += SCOPE
    return replace(finding, exploitability=status, exploitability_reason=reason)
