from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.esc6 import ca_admits
from ce2t.analysis.template_exposure import published_ca_ids
from ce2t.models import (
    CertificateAuthority,
    CertificateTemplate,
    CollectionSnapshot,
    EndpointProtocol,
    EnrollmentEndpoint,
    Evidence,
    ExploitabilityStatus,
    Finding,
    ObjectReference,
    ReferenceRole,
)
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    DOMAIN_COMPUTERS_RID,
    DOMAIN_CONTROLLERS_RID,
    DOMAIN_USERS_RID,
    ENTERPRISE_DOMAIN_CONTROLLERS_SID,
    EVERYONE_SID,
)


class ESC8Check(BaseCheck):
    esc_id = "ESC8"
    name = "NTLM relay to HTTP enrollment endpoints"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for authority in sorted(
            snapshot.certificate_authorities,
            key=lambda candidate: (candidate.name.casefold(), candidate.stable_id),
        ):
            endpoints = relay_endpoints(snapshot, authority)
            relayable = [endpoint for endpoint in endpoints if relay_status(endpoint)]
            # NTLM confirmed but Extended Protection unknown is reported, not dropped.
            unconfirmed = [
                endpoint
                for endpoint in endpoints
                if endpoint.reachable and endpoint.ntlm_enabled and relay_status(endpoint) is None
            ]
            if not relayable and not unconfirmed:
                continue
            templates = relay_templates(snapshot, authority)
            unresolved = unresolved_relay_templates(snapshot, authority)
            fingerprint = hashlib.sha256(f"ESC8|{authority.stable_id}".encode()).hexdigest()
            evidence = [
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name=f"Enrollment endpoint ({endpoint.source})",
                    observed_value=f"{endpoint.url}: {_describe(endpoint)}",
                    expected_secure_value="HTTPS only with EPA required, or NTLM disabled",
                    explanation=(
                        "Observed by unauthenticated NTLM negotiation and, over HTTPS, NTLM "
                        "authentication with and without channel binding."
                    ),
                )
                for endpoint in endpoints
            ]
            evidence.append(
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name="certificateTemplates (relay victim authentication)",
                    observed_value=",\n".join(
                        f"{template.name} ({', '.join(victims)})" for template, victims in templates
                    )
                    or "<none>",
                    expected_secure_value="No relayable endpoint while such templates exist",
                    explanation=(
                        "Published authentication-capable templates without manager approval or "
                        "authorized signatures that a user or computer relay victim can enroll in."
                    ),
                )
            )
            if unresolved:
                evidence.append(
                    Evidence(
                        source_dn=authority.distinguished_name,
                        attribute_name="nTSecurityDescriptor (relay victim templates)",
                        observed_value=",\n".join(template.name for template in unresolved),
                        expected_secure_value="Complete template enrollment ACL evidence",
                        explanation="Missing or incomplete ACLs leave enrollment rights unknown.",
                    )
                )
            if not templates and unresolved:
                title = (
                    "ESC8 (unconfirmed): Enrollment endpoint accepts NTLM; template ACLs unknown"
                )
            elif not templates:
                title = "ESC8 (precondition): Enrollment endpoint accepts relayed NTLM"
            elif relayable:
                title = "ESC8: NTLM relay to HTTP enrollment endpoint"
            else:
                title = "ESC8 (unconfirmed): Enrollment endpoint accepts NTLM; EPA unknown"
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title=title,
                    severity="high" if templates else "medium",
                    confidence="high" if relayable and (templates or not unresolved) else "low",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=authority.name,
                    affected_reference=authority.distinguished_name,
                    description=(
                        "An HTTP enrollment endpoint of the CA accepts NTLM authentication "
                        "without binding it to the TLS channel, or its binding protection is "
                        "unconfirmed. Authentication obtained from a user or computer account "
                        "can potentially be relayed to enroll a certificate for that account, "
                        "subject to enrollment rights and issuance policy."
                    ),
                    remediation=(
                        "Disable HTTP on the web enrollment and CES sites, require SSL, set "
                        "Extended Protection for Authentication to Required, and disable NTLM "
                        "for IIS where possible (KB5005413)."
                    ),
                    evidence=tuple(evidence),
                    # The CA and each template a relay victim can enroll in; each is
                    # independently requestable once an authentication is relayed. The
                    # endpoint stays in evidence: web enrollment is not published in the
                    # directory, so the collected CES URLs are not the relay target.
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
                                for template, _ in templates
                            ),
                        )
                        if templates
                        else ()
                    ),
                    prerequisites=(
                        "The actor can induce a user or computer account to authenticate to a "
                        "relay host",
                        "The relay host can reach the enrollment endpoint",
                        "A published authentication template is enrollable by the victim account",
                        "The CA service permits enrollment by that victim account and "
                        "issues the request without manual approval",
                    ),
                    exploit_module="exploit/esc8",
                )
            )
        return findings


def relay_status(endpoint: EnrollmentEndpoint) -> bool | None:
    """Whether NTLM authentication relayed to the endpoint is accepted."""
    if endpoint.reachable is False or endpoint.ntlm_enabled is False:
        return False
    if endpoint.reachable is not True or endpoint.ntlm_enabled is None:
        return None
    if endpoint.protocol is EndpointProtocol.HTTP:
        # Channel binding needs TLS, so EPA cannot tie plain-HTTP NTLM to its channel.
        return True
    if endpoint.extended_protection is None:
        return None
    return not endpoint.extended_protection


def relay_endpoints(
    snapshot: CollectionSnapshot, authority: CertificateAuthority
) -> tuple[EnrollmentEndpoint, ...]:
    """HTTP(S) endpoints of this CA that can issue new certificates."""
    return tuple(
        endpoint
        for endpoint in snapshot.enrollment_endpoints
        if endpoint.ca_id == authority.stable_id
        and endpoint.protocol in (EndpointProtocol.HTTP, EndpointProtocol.HTTPS)
        and not endpoint.renewal_only
    )


def relay_victims(snapshot: CollectionSnapshot) -> tuple[tuple[str, frozenset[str]], ...]:
    """Representative tokens of domain users, computers and controllers as relay victims."""
    base = frozenset({EVERYONE_SID, AUTHENTICATED_USERS_SID})
    domain_sid = snapshot.domain.domain_sid
    controllers = base | {ENTERPRISE_DOMAIN_CONTROLLERS_SID}
    computers = base
    users = base
    if domain_sid:
        controllers |= {f"{domain_sid}-{DOMAIN_CONTROLLERS_RID}"}
        computers |= {f"{domain_sid}-{DOMAIN_COMPUTERS_RID}"}
        users |= {f"{domain_sid}-{DOMAIN_USERS_RID}"}
    return (
        ("domain controllers", controllers),
        ("domain computers", computers),
        ("domain users", users),
    )


def relay_template_candidates(
    snapshot: CollectionSnapshot, authority: CertificateAuthority
) -> tuple[CertificateTemplate, ...]:
    """Published automatic-issuance authentication templates, before checking enrollment ACLs."""
    return tuple(
        template
        for template in sorted(snapshot.certificate_templates, key=lambda item: item.name)
        if authority.stable_id in published_ca_ids(snapshot, template.stable_id)
        and (template.client_authentication_enabled() or template.has_no_eku())
        and not template.requires_manager_approval()
        and not template.requires_authorized_signatures()
    )


def unresolved_relay_templates(
    snapshot: CollectionSnapshot, authority: CertificateAuthority
) -> tuple[CertificateTemplate, ...]:
    """Incomplete template ACLs that could still permit a supported victim's enrollment."""
    if all(ca_admits(authority, token) is False for _, token in relay_victims(snapshot)):
        return ()
    return tuple(
        template
        for template in relay_template_candidates(snapshot, authority)
        if template.security_descriptor is None
        or not template.security_descriptor.access_evidence_complete
    )


def relay_templates(
    snapshot: CollectionSnapshot, authority: CertificateAuthority
) -> tuple[tuple[CertificateTemplate, tuple[str, ...]], ...]:
    """Authentication templates a supported user or computer relay victim can enroll in."""
    victims = relay_victims(snapshot)
    result = []
    for template in relay_template_candidates(snapshot, authority):
        descriptor = template.security_descriptor
        if (
            descriptor is None
            or not descriptor.access_evidence_complete
        ):
            continue
        names = tuple(
            name
            for name, token in victims
            if descriptor.can_enroll(token) and ca_admits(authority, token) is not False
        )
        if names:
            result.append((template, names))
    return tuple(result)


def _describe(endpoint: EnrollmentEndpoint) -> str:
    def text(value: bool | None) -> str:
        return "unknown" if value is None else "yes" if value else "no"

    epa = (
        "n/a (HTTP)"
        if endpoint.protocol is EndpointProtocol.HTTP
        else text(endpoint.extended_protection)
    )
    return (
        f"reachable={text(endpoint.reachable)}, NTLM={text(endpoint.ntlm_enabled)}, "
        f"EPA required={epa}"
    )
