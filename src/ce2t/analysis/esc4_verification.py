from __future__ import annotations

from dataclasses import dataclass, replace

from ce2t.analysis.acl_analyzer import NAME_FLAG_RIGHT, ACLAnalyzer
from ce2t.analysis.ca_policy_access import ca_enrollment_access, combine_path_statuses
from ce2t.analysis.checks.template_exposure import (
    published_ca_ids,
    published_ca_names,
    template_by_dn,
)
from ce2t.models import (
    CertificateTemplate,
    CollectionSnapshot,
    Evidence,
    Finding,
    Principal,
)
from ce2t.models.constants import WRITE_DACL
from ce2t.models.finding import ExploitabilityStatus as Status


@dataclass(frozen=True, slots=True)
class TemplateControl:
    """What the actor's template control can establish, with no change performed."""

    rewrite_acl: bool
    enrollment: bool
    configure: bool
    narrow: bool

    @property
    def permits(self) -> bool:
        return self.enrollment and (self.configure or self.narrow)


def template_control(
    template: CertificateTemplate, actor: Principal, rights: tuple[str, ...]
) -> TemplateControl:
    """Derive the ESC4 capabilities from one actor's effective rights on a template."""
    descriptor = template.security_descriptor
    if descriptor is None or not descriptor.access_evidence_complete:
        return TemplateControl(False, False, False, False)
    # WriteOwner alone does not bypass OWNER RIGHTS ACEs. Evaluate the resulting
    # ownership in memory before claiming that the actor could rewrite the DACL.
    rewrite_acl = ACLAnalyzer.has_write_dacl(descriptor, actor)
    if not rewrite_acl and ACLAnalyzer.has_write_owner(descriptor, actor):
        rewrite_acl = replace(descriptor, owner_sid=actor.sid).has_access(
            actor.token_sids, WRITE_DACL
        )
    return TemplateControl(
        rewrite_acl=rewrite_acl,
        enrollment=rewrite_acl or descriptor.can_enroll(actor.token_sids),
        configure=rewrite_acl or ACLAnalyzer.has_write_property(descriptor, actor),
        narrow=NAME_FLAG_RIGHT in rights,
    )


def assess_esc4(finding: Finding, snapshot: CollectionSnapshot) -> Finding:
    if not snapshot.complete:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="ESC4 assessment has incomplete directory/token evidence",
        )
    template = template_by_dn(snapshot, finding.affected_reference)
    if (
        template is None
        or template.security_descriptor is None
        or not template.security_descriptor.access_evidence_complete
    ):
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="Complete template ACL evidence is unavailable; recollect",
        )
    rights = ACLAnalyzer.template_control_rights(template, snapshot.current_principal)
    if not rights:
        return replace(
            finding,
            exploitability=Status.NOT_EXPLOITABLE,
            exploitability_reason=(
                f"{snapshot.current_principal.name} has no confirmed template-control path"
            ),
        )
    reason = (
        f"{snapshot.current_principal.name} can control the template via {', '.join(rights)}"
    )
    if not published_ca_names(snapshot, template.stable_id):
        return replace(
            finding,
            exploitability=Status.NOT_EXPLOITABLE,
            exploitability_reason=reason + "; unpublished, so certificate issuance is unavailable",
        )
    return evaluate_esc4_path(finding, snapshot, template, rights)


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

    control = template_control(template, actor, rights)
    rewrite_acl = control.rewrite_acl
    enrollment = control.enrollment
    configure = control.configure
    narrow = control.narrow
    template_permits = control.permits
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
                elif not policy.uses_default_policy_module():
                    reason = "CA issuance policy is unavailable or custom"
                elif policy.requires_pending_approval():
                    status, reason = Status.NOT_EXPLOITABLE, "CA requires pending/manual approval"
                elif permitted is None:
                    reason = "CA service enrollment rights could not be established"
                elif policy.request_disposition is None:
                    reason = "CA request disposition is unavailable"
                elif not policy.issues_automatically():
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
                observed_value=f"{status.value}; actor={actor.name} ({actor.sid}); "
                f"template={template.name}; security_source={source}",
                expected_secure_value="CA enrollment or issuance policy blocks the path",
                explanation=reason,
            )
        )
    status = combine_path_statuses(status for status, _ in decisions)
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
