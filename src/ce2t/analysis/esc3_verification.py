from __future__ import annotations

from dataclasses import replace

from ce2t.analysis.ca_policy_access import (
    agent_access,
    agent_template_access,
    ca_enrollment_access,
    combine_path_statuses,
)
from ce2t.analysis.checks.esc3 import ESC3_TARGET_ATTRIBUTE
from ce2t.analysis.checks.template_exposure import published_ca_ids, template_by_dn
from ce2t.models import CertificateTemplate, CollectionSnapshot, Evidence, Finding
from ce2t.models.constants import (
    CT_FLAG_SUBJECT_ALT_REQUIRE_DNS,
    CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS,
    CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL,
    CT_FLAG_SUBJECT_ALT_REQUIRE_UPN,
    CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME,
    CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN,
    CT_FLAG_SUBJECT_REQUIRE_EMAIL,
)
from ce2t.models.finding import ExploitabilityStatus as Status


def assess_esc3(finding: Finding, snapshot: CollectionSnapshot) -> Finding:
    source = template_by_dn(snapshot, finding.affected_reference)
    target_reference = next(
        (
            evidence.source_dn
            for evidence in finding.evidence
            if evidence.attribute_name == ESC3_TARGET_ATTRIBUTE
        ),
        "",
    )
    target = template_by_dn(snapshot, target_reference)
    if (
        source is None
        or target is None
        or source.security_descriptor is None
        or target.security_descriptor is None
        or not source.security_descriptor.access_evidence_complete
        or not target.security_descriptor.access_evidence_complete
    ):
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="Source or target enrollment ACL evidence is unavailable",
        )
    if not snapshot.complete or snapshot.esc3_verification_errors:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason=(
                "Incomplete directory/token evidence; recollect before verification"
            ),
        )
    missing_paths = tuple(
        template.display_name
        for template in (source, target)
        if template.security_descriptor is None
        or not template.security_descriptor.can_enroll(snapshot.current_principal.token_sids)
    )
    if missing_paths:
        return replace(
            finding,
            exploitability=Status.NOT_EXPLOITABLE,
            exploitability_reason=(
                f"{snapshot.current_principal.name} cannot enroll in: "
                f"{', '.join(missing_paths)}"
            ),
        )
    return verify_ca_paths(finding, snapshot, source, target)


def verify_ca_paths(
    finding: Finding,
    snapshot: CollectionSnapshot,
    source: CertificateTemplate,
    target: CertificateTemplate,
) -> Finding:
    subject = snapshot.esc3_target
    if snapshot.esc3_verification_errors or not snapshot.complete:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason=(
                "Verification evidence incomplete: "
                + "; ".join(
                    snapshot.esc3_verification_errors
                    or snapshot.collection_errors
                    or ("directory collection incomplete",)
                )
            ),
        )
    if subject is not None and subject.sid.casefold() == snapshot.current_principal.sid.casefold():
        return replace(
            finding,
            exploitability=Status.NOT_EXPLOITABLE,
            exploitability_reason="The represented user is the current actor; "
            "this selection does not test impersonation of another principal",
        )
    common = published_ca_ids(snapshot, source.stable_id) & published_ca_ids(
        snapshot, target.stable_id
    )
    decisions: list[tuple[Status, str]] = []
    evidence: list[Evidence] = []
    for ca in snapshot.certificate_authorities:
        if ca.stable_id not in common:
            continue
        policy = ca.service_policy
        observation = policy.agent_restrictions_observation if policy is not None else None
        unrestricted_reason = (
            "enrollment-agent restrictions not configured; "
            f"EnrollmentAgentRights value absent via {observation.source}"
            if observation is not None and observation.outcome == "absent"
            else "enrollment-agent restrictions disabled"
        )
        allowed: bool | None = None
        reason = "CA policy not collected"
        try:
            enrollment = (
                ca_enrollment_access(policy.security, snapshot.current_principal.token_sids)
                if policy is not None and policy.security is not None
                else None
            )
            restrictions = None
            if policy is not None:
                if policy.restrictions_enabled is False:
                    restrictions = True
                elif policy.restrictions_enabled and policy.agent_restrictions is not None:
                    restrictions = (
                        agent_access(
                            policy.agent_restrictions,
                            snapshot.current_principal.token_sids,
                            subject.token_sids,
                            target.name,
                        )
                        if subject is not None
                        else agent_template_access(
                            policy.agent_restrictions,
                            snapshot.current_principal.token_sids,
                            target.name,
                        )
                    )
            if enrollment is False:
                allowed, reason = False, "CA service ACL denies enrollment to the current actor"
            elif restrictions is False:
                allowed, reason = False, "CA enrollment-agent restrictions block this target path"
            elif policy is not None and policy.requires_pending_approval():
                allowed, reason = False, "CA policy requires pending/manual approval"
            elif enrollment is None or restrictions is None:
                reason = (
                    "CA-level enrollment rights and enrollment-agent restrictions "
                    "were not collected"
                    if policy is None
                    else "CA enrollment rights or enrollment-agent scope could not be established"
                )
                if subject is None and policy is not None and policy.restrictions_enabled:
                    reason += "; subject-specific or unresolved enrollment-agent restrictions"
            elif (
                policy is None
                or policy.issues_automatically() is None
                or not policy.uses_default_policy_module()
            ):
                reason = "CA issuance policy is unavailable or custom"
            elif not policy.issues_automatically():
                reason = "CA request disposition is not confirmed automatic issuance"
            elif target.authorized_signatures_required > 1:
                reason = (
                    "Target requires multiple authorized signatures; additional signers unverified"
                )
            elif target.schema_version > 1 and set(target.ra_application_policy_oids) - set(
                source.effective_application_policy_oids()
            ):
                reason = "Additional target signature policies are not satisfied by this source"
            else:
                missing = (
                    _missing_subject_attributes(target, dict(snapshot.esc3_target_attributes))
                    if subject is not None
                    else []
                )
                if missing:
                    allowed, reason = (
                        False,
                        "Target user lacks required attributes: " + ", ".join(missing),
                    )
                else:
                    allowed, reason = (
                        True,
                        (
                            "CA enrollment permitted; "
                            + (
                                unrestricted_reason
                                if policy.restrictions_enabled is False
                                else "enrollment-agent restrictions permit this agent/template/user"
                                if subject is not None
                                else "enrollment-agent restrictions permit this agent/template "
                                "for all authenticated subjects"
                            )
                        ),
                    )
        except (ValueError, UnicodeError):
            reason = "Malformed or unsupported CA policy; cannot establish access"
        if policy is not None and policy.errors and allowed is not False:
            reason += "; " + "; ".join(policy.errors)
        status = (
            Status.UNKNOWN
            if allowed is None
            else (Status.EXPLOITABLE if allowed else Status.NOT_EXPLOITABLE)
        )
        decisions.append((status, f"{ca.name}: {reason}"))
        if observation is not None:
            observed_status = (
                f"0x{observation.status:08x}" if observation.status is not None else "<none>"
            )
            evidence.append(
                Evidence(
                    source_dn=ca.distinguished_name,
                    attribute_name="EnrollmentAgentRights",
                    observed_value=f"{observation.outcome}; source={observation.source}; "
                    f"status={observed_status}",
                    expected_secure_value="Restrictions limit the agent/template/subject scope",
                    explanation=(
                        unrestricted_reason if observation.outcome == "absent"
                        else f"Enrollment-agent policy observation: {observation.outcome}"
                    ),
                )
            )
        sources = (
            ", ".join(f"{name}={transport}" for name, transport in policy.field_sources)
            if policy is not None else ""
        )
        actor = f"{snapshot.current_principal.name} ({snapshot.current_principal.sid})"
        subject_label = (
            f"{subject.name} ({subject.sid})" if subject is not None else "<not selected>"
        )
        evidence.append(
            Evidence(
                source_dn=ca.distinguished_name,
                attribute_name="CA policy ESC3 configuration assessment",
                observed_value=f"{status.value}; actor={actor}; subject={subject_label}; "
                f"template={target.name}; sources={sources or '<unspecified>'}",
                expected_secure_value="CA service or enrollment-agent policy blocks the path",
                explanation=reason,
            )
        )
    status = combine_path_statuses(status for status, _ in decisions)
    return replace(
        finding,
        exploitability=status,
        confidence=(
            "high" if status is not Status.UNKNOWN and subject is not None else finding.confidence
        ),
        exploitability_reason=(
            (
                f"Configuration assessment for {snapshot.current_principal.name} acting as "
                f"{subject.name}: "
                if subject is not None
                else "ESC3 template/CA configuration assessment for "
                f"{snapshot.current_principal.name}: "
            )
            + "; ".join(reason for _, reason in decisions)
            + (
                ". Scope: this actor, represented user, and shared-CA template path only; "
                if subject is not None
                else ". Scope: this actor and shared-CA template path; "
                "individual represented-user attributes and eligibility were not assessed; "
            )
            + "certificate issuance and authentication were not attempted."
        ),
        evidence=finding.evidence + tuple(evidence),
    )


def _missing_subject_attributes(
    template: CertificateTemplate, attributes: dict[str, str]
) -> list[str]:
    requirements = (
        (CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL | CT_FLAG_SUBJECT_REQUIRE_EMAIL, "mail"),
        (
            CT_FLAG_SUBJECT_ALT_REQUIRE_DNS
            | CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN
            | CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS,
            "dNSHostName",
        ),
        (CT_FLAG_SUBJECT_ALT_REQUIRE_UPN, "userPrincipalName"),
        (CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME, "cn"),
    )
    return [
        name
        for mask, name in requirements
        if template.name_flags & mask and not attributes.get(name)
    ]
