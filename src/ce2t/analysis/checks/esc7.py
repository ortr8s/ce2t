from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.ca_policy_access import ca_service_access
from ce2t.analysis.template_exposure import low_privileged_principals, published_ca_ids
from ce2t.models import (
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    Evidence,
    ExploitabilityStatus,
    Finding,
    ObjectReference,
    ReferenceRole,
)
from ce2t.models.constants import CA_ACCESS_ADMIN, CA_ACCESS_OFFICER

MANAGE_CA = "ManageCA"
MANAGE_CERTIFICATES = "ManageCertificates"
CA_RIGHTS = ((MANAGE_CA, CA_ACCESS_ADMIN), (MANAGE_CERTIFICATES, CA_ACCESS_OFFICER))


class ESC7Check(BaseCheck):
    esc_id = "ESC7"
    name = "Low-privileged CA management rights"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        principals = low_privileged_principals(snapshot)
        for authority in sorted(
            snapshot.certificate_authorities,
            key=lambda candidate: (candidate.name.casefold(), candidate.stable_id),
        ):
            policy = authority.service_policy
            if policy is None or policy.security is None:
                continue
            holders = [
                (principal, held)
                for principal in principals
                if (
                    held := tuple(
                        name
                        for name, granted in ca_rights(authority, principal.token_sids).items()
                        if granted
                    )
                )
            ]
            if not holders:
                continue
            manage_ca = any(MANAGE_CA in held for _, held in holders)
            templates = officer_templates(snapshot, authority)
            escalates = manage_ca or bool(templates)
            source = dict(policy.field_sources).get("security", "<unspecified>")
            fingerprint = hashlib.sha256(f"ESC7|{authority.stable_id}".encode()).hexdigest()
            evidence = [
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name="CA service ACL (Security)",
                    observed_value=(
                        f"{principal.name} ({principal.sid}): {', '.join(held)}\nsource={source}"
                    ),
                    expected_secure_value="ManageCA and ManageCertificates held by CA admins only",
                    explanation=(
                        "Effective CA service rights evaluated with token memberships and "
                        "ordered deny/allow ACEs."
                    ),
                )
                for principal, held in holders
            ]
            evidence.append(
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name="certificateTemplates (manager-issuable authentication)",
                    observed_value=",\n".join(template.name for template in templates) or "<none>",
                    expected_secure_value="No published requester-subject authentication template",
                    explanation=(
                        "Published templates on which the requester supplies the subject of an "
                        "authentication-capable certificate. A certificate manager can issue a "
                        "denied or pending request for them regardless of the template "
                        "enrollment ACL or manager approval."
                    ),
                )
            )
            if manage_ca:
                description = (
                    "A low-privileged principal holds ManageCA on the CA service. ManageCA can "
                    "grant certificate-manager rights and publish templates such as SubCA, so "
                    "the holder can issue a requester-subject authentication certificate even "
                    "when the template's enrollment ACL denies the request."
                )
            elif templates:
                description = (
                    "A low-privileged principal holds ManageCertificates on the CA service and "
                    "the CA publishes a template on which the requester supplies the subject of "
                    "an authentication-capable certificate. The manager can issue their own "
                    "denied or pending request, bypassing the template's enrollment ACL and "
                    "manager approval."
                )
            else:
                description = (
                    "A low-privileged principal holds ManageCertificates on the CA service, but "
                    "the CA publishes no template on which the requester supplies the subject "
                    "of an authentication-capable certificate. Any such template published "
                    "later becomes issuable by the manager."
                )
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title=(
                        "ESC7: Low-privileged principal can manage the CA"
                        if escalates
                        else "ESC7 (precondition): Low-privileged certificate manager on CA"
                    ),
                    severity="high" if escalates else "medium",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=authority.name,
                    affected_reference=authority.distinguished_name,
                    description=description,
                    remediation=(
                        "Remove ManageCA and Issue and Manage Certificates from non-administrative "
                        "principals in the CA's Security settings, and enable officer "
                        "restrictions where certificate managers are required."
                    ),
                    evidence=tuple(evidence),
                    prerequisites=(
                        "The actor holds ManageCA, or ManageCertificates without officer "
                        "restrictions excluding the actor's requests",
                        "A requester-subject authentication template is published on the CA, or "
                        "ManageCA is held to publish one",
                        "The target authentication service accepts the issued identity mapping",
                    ),
                    exploit_module="exploit/esc7",
                    # The CA and each published requester-subject template: a certificate
                    # manager can issue each regardless of its enrollment ACL. When none is
                    # published (a ManageCA-only precondition), there is nothing to issue.
                    related=(
                        (
                            ObjectReference(
                                role=ReferenceRole.ISSUING_CA,
                                stable_id=authority.stable_id,
                                name=authority.name,
                                distinguished_name=authority.distinguished_name,
                            ),
                            *(
                                ObjectReference(
                                    role=ReferenceRole.TEMPLATE,
                                    stable_id=template.stable_id,
                                    name=template.name,
                                    distinguished_name=template.distinguished_name,
                                )
                                for template in templates
                            ),
                        )
                        if templates
                        else ()
                    ),
                )
            )
        return findings


def ca_rights(authority: CertificateAuthority, token: frozenset[str]) -> dict[str, bool | None]:
    """ManageCA and ManageCertificates on the CA service ACL; None when unestablished."""
    policy = authority.service_policy
    if policy is None or policy.security is None:
        return {name: None for name, _ in CA_RIGHTS}
    try:
        return {name: ca_service_access(policy.security, token, right) for name, right in CA_RIGHTS}
    except (ValueError, UnicodeError):
        return {name: None for name, _ in CA_RIGHTS}


def issues_requester_subject(template: CertificateTemplate) -> bool:
    """The requester names the subject of a certificate usable for authentication."""
    return (
        template.enrollee_supplies_subject()
        and (template.client_authentication_enabled() or template.has_no_eku())
        and not template.requires_authorized_signatures()
    )


def officer_templates(
    snapshot: CollectionSnapshot, authority: CertificateAuthority
) -> tuple[CertificateTemplate, ...]:
    """Templates on this CA a certificate manager can issue for any requested subject."""
    return tuple(
        template
        for template in sorted(snapshot.certificate_templates, key=lambda item: item.name)
        if authority.stable_id in published_ca_ids(snapshot, template.stable_id)
        and issues_requester_subject(template)
    )
