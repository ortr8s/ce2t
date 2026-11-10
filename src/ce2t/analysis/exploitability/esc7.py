from __future__ import annotations

from dataclasses import replace

from ce2t.analysis.checks.esc6 import ca_admits
from ce2t.analysis.checks.esc7 import (
    MANAGE_CA,
    MANAGE_CERTIFICATES,
    ca_rights,
    issues_requester_subject,
    officer_templates,
)
from ce2t.models import CollectionSnapshot, Finding
from ce2t.models.finding import ExploitabilityStatus as Status

SCOPE = (
    " Scope: CA service rights and template configuration only; no CA setting was changed "
    "and certificate issuance and authentication were not attempted."
)


def assess_esc7(finding: Finding, snapshot: CollectionSnapshot) -> Finding:
    actor = snapshot.current_principal
    authority = next(
        (
            candidate
            for candidate in snapshot.certificate_authorities
            if candidate.distinguished_name.casefold() == finding.affected_reference.casefold()
        ),
        None,
    )
    policy = authority.service_policy if authority is not None else None
    if not snapshot.complete or authority is None or policy is None or policy.security is None:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="ESC7 assessment has incomplete directory/token or CA evidence",
        )
    rights = ca_rights(authority, actor.token_sids)
    manage_ca, officer = rights[MANAGE_CA], rights[MANAGE_CERTIFICATES]
    status = Status.UNKNOWN
    if manage_ca:
        published = ", ".join(template.name for template in officer_templates(snapshot, authority))
        names = ", ".join(
            template.name
            for template in sorted(snapshot.certificate_templates, key=lambda item: item.name)
            if issues_requester_subject(template)
        )
        if names:
            status = Status.EXPLOITABLE
            path = (
                f"issue its own denied request for {published}"
                if published
                else f"publish one of {names}, and issue its own denied request"
            )
            reason = (
                f"{actor.name} holds ManageCA on {authority.name}: it can grant itself "
                f"ManageCertificates and {path}." + SCOPE
            )
        else:
            reason = (
                f"{actor.name} holds ManageCA on {authority.name}, but no requester-subject "
                "authentication template was collected to publish"
            )
    elif officer:
        templates = officer_templates(snapshot, authority)
        enrollment = ca_admits(authority, actor.token_sids)
        if not templates:
            reason = (
                f"{actor.name} holds ManageCertificates on {authority.name}, which publishes no "
                "requester-subject authentication template"
            )
            if manage_ca is False:
                status = Status.NOT_EXPLOITABLE
            else:
                reason += "; ManageCA could not be established"
        elif enrollment is False:
            status = Status.NOT_EXPLOITABLE
            reason = f"CA service ACL on {authority.name} denies enrollment to {actor.name}"
        elif enrollment is None:
            reason = f"CA enrollment rights on {authority.name} could not be established"
        elif policy.officer_restrictions_enabled is None:
            reason = f"Officer restrictions on {authority.name} could not be established"
        elif policy.officer_restrictions_enabled:
            reason = f"Officer restrictions on {authority.name} are enabled and were not evaluated"
        else:
            status = Status.EXPLOITABLE
            reason = (
                f"{actor.name} holds ManageCertificates on {authority.name} and can issue its "
                "own denied or pending request for "
                f"{', '.join(template.name for template in templates)}." + SCOPE
            )
    elif manage_ca is False and officer is False:
        status = Status.NOT_EXPLOITABLE
        reason = f"{actor.name} holds neither ManageCA nor ManageCertificates on {authority.name}"
    else:
        reason = (
            f"ManageCA/ManageCertificates on {authority.name} could not be established for "
            f"{actor.name}"
        )
    return replace(finding, exploitability=status, exploitability_reason=reason)
