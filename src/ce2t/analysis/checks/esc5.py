from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ce2t.analysis.acl_analyzer import ACLAnalyzer
from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.ca_policy_access import ca_service_access
from ce2t.analysis.checks.evidence_labels import owner_label
from ce2t.analysis.checks.template_exposure import (
    low_privileged_principals,
    pki_directory_objects,
)
from ce2t.models import (
    CertificateAuthority,
    CollectionSnapshot,
    Evidence,
    ExploitabilityStatus,
    Finding,
    PKIObject,
    Principal,
    PrincipalType,
    SecurityDescriptor,
)
from ce2t.models.constants import (
    CA_ACCESS_ADMIN,
    CERT_PUBLISHERS_RID,
    CERTIFICATE_TEMPLATES_ATTRIBUTE_GUID,
    PKI_CERTIFICATE_TEMPLATE_CLASS_GUID,
)

DIRECT_CONTROL = frozenset({"GenericAll", "WriteDacl", "Owner (WriteDacl)", "WriteOwner"})
PUBLISH_TEMPLATES = "WriteProperty (certificateTemplates -> publish templates)"
PROPERTY_WRITES = frozenset({"GenericWrite", "WriteProperty (all properties)", PUBLISH_TEMPLATES})
CREATE_CHILD = "CreateChild (all child classes)"
CREATE_TEMPLATE = "CreateChild (pKICertificateTemplate)"
# Attributes of these classes carry certificate trust (cACertificate), template publication
# (certificateTemplates) or issuance-policy group links (msDS-OIDToGroupLink).
PROPERTY_SENSITIVE_CLASSES = frozenset(
    {"certificationauthority", "pkienrollmentservice", "mspki-enterprise-oid"}
)


@dataclass(frozen=True, slots=True)
class ControlPath:
    rights: tuple[str, ...]
    escalation: tuple[str, ...]
    creates_templates: bool = False
    unresolved_publication: tuple[str, ...] = ()


class ESC5Check(BaseCheck):
    esc_id = "ESC5"
    name = "Low-privileged control of PKI directory objects"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        principals = tuple(
            principal
            for principal in low_privileged_principals(snapshot)
            if not expected_pki_principal(snapshot, principal)
        )
        for item in sorted(
            pki_directory_objects(snapshot),
            key=lambda candidate: (candidate.name.casefold(), candidate.stable_id),
        ):
            descriptor = item.security_descriptor
            if descriptor is None or not descriptor.access_evidence_complete:
                continue
            paths = [
                (principal, path)
                for principal in principals
                if (path := control_path(snapshot, item, principal)).rights
            ]
            if not paths:
                continue
            escalates = any(path.escalation for _, path in paths)
            fingerprint = hashlib.sha256(f"ESC5|{item.stable_id}".encode()).hexdigest()
            evidence = [
                Evidence(
                    source_dn=item.distinguished_name,
                    attribute_name="nTSecurityDescriptor (effective object control)",
                    observed_value=f"{principal.name} ({principal.sid}): {_describe(path)}",
                    expected_secure_value="PKI object control restricted to PKI administrators",
                    explanation=(
                        "Effective rights evaluated with token memberships, ordered deny/allow "
                        "ACEs, inheritance scope, and owner rights; classified by object role."
                    ),
                )
                for principal, path in paths
            ]
            evidence.extend(
                (
                    Evidence(
                        source_dn=item.distinguished_name,
                        attribute_name="nTSecurityDescriptor.Owner",
                        observed_value=(
                            owner_label(snapshot, descriptor.owner_sid)
                            if descriptor.owner_sid
                            else "<none>"
                        ),
                        expected_secure_value="Trusted owner with appropriately restricted rights",
                        explanation="Ownership can permit changing the object's DACL.",
                    ),
                    Evidence(
                        source_dn=item.distinguished_name,
                        attribute_name="objectClass",
                        observed_value=item.object_class or "<unknown>",
                        expected_secure_value="Object role does not affect certificate trust",
                        explanation=(
                            "Full control escalates on any PKI object. Property writes escalate "
                            "only on CA, NTAuth/AIA and OID objects. Creating templates "
                            "escalates only together with a way to publish them on a CA."
                        ),
                    ),
                )
            )
            dangling = dangling_publications(snapshot)
            if dangling and _is_templates_container(snapshot, item):
                evidence.append(
                    Evidence(
                        source_dn=item.distinguished_name,
                        attribute_name="certificateTemplates (dangling publications)",
                        observed_value=",\n".join(
                            f"{ca}: {', '.join(names)}" for ca, names in dangling
                        ),
                        expected_secure_value="Every published name has a template object",
                        explanation=(
                            "A CA publishes these names but no template object was collected. "
                            "Creating a template with such a name makes it issuable without "
                            "any publish right. A template hidden from the scanning account by "
                            "its ACL also looks missing; creating it would then fail."
                        ),
                    )
                )
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title=(
                        "ESC5: Low-privileged control of a PKI directory object"
                        if escalates
                        else "ESC5 (precondition): Low-privileged write on a PKI directory object"
                    ),
                    severity="high" if escalates else "medium",
                    confidence="high",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=item.name,
                    affected_reference=item.distinguished_name,
                    description=(
                        "A low-privileged principal has control permissions over an AD CS object "
                        "in the PKI configuration container. Depending on the object, this can "
                        "permit creating or publishing certificate templates, trusting a rogue "
                        "CA, or changing CA enrollment configuration."
                        if escalates
                        else "A low-privileged principal can write to or create objects under "
                        "an AD CS configuration object. On its own this is not an escalation "
                        "path, but it becomes one together with a publishing or CA-management "
                        "right (for example ManageCA, ESC7)."
                    ),
                    remediation=(
                        "Restrict ownership, WriteDacl, WriteOwner, full-control, write-property "
                        "and create-child grants on PKI configuration objects to PKI "
                        "administrators. Review permissions inherited from "
                        "CN=Public Key Services."
                    ),
                    evidence=tuple(evidence),
                    prerequisites=(
                        "The actor holds the reported control right on the object",
                        "The object's role enables a downstream certificate abuse",
                        "CA issuance controls and authentication mapping permit that abuse",
                    ),
                    exploit_module="exploit/esc5",
                )
            )
        return findings


def control_path(
    snapshot: CollectionSnapshot, item: PKIObject, principal: Principal
) -> ControlPath:
    if item.security_descriptor is None:
        return ControlPath(rights=(), escalation=())
    rights = _object_rights(
        item.object_class, item.security_descriptor, principal, include_create_child=True
    )
    escalation = _escalation_rights(item.object_class, rights)
    if not _is_templates_container(snapshot, item):
        return ControlPath(rights=rights, escalation=escalation)
    if (
        CREATE_CHILD not in rights
        and "GenericAll" not in rights
        and ACLAnalyzer.has_create_child(
            item.security_descriptor, principal, PKI_CERTIFICATE_TEMPLATE_CLASS_GUID
        )
    ):
        rights += (CREATE_TEMPLATE,)
    if CREATE_CHILD not in rights and CREATE_TEMPLATE not in rights:
        return ControlPath(rights=rights, escalation=escalation)
    confirmed, unresolved = publishing_primitives(snapshot, principal)
    if confirmed:
        escalation += (f"CreateChild + publish via {'; '.join(confirmed)}",)
    return ControlPath(
        rights=rights,
        escalation=escalation,
        creates_templates=True,
        unresolved_publication=() if confirmed else unresolved,
    )


def publishing_primitives(
    snapshot: CollectionSnapshot, principal: Principal
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (confirmed, unresolved) ways for the principal to publish a template on a CA."""
    confirmed: list[str] = []
    unresolved: list[str] = []
    dangling = dict(dangling_publications(snapshot))
    for authority in snapshot.certificate_authorities:
        names = dangling.get(authority.name, ())
        if names and snapshot.complete:
            # A published name without a template object: creating it is publishing it.
            confirmed.append(f"{authority.name} dangling publication ({', '.join(names)})")
            continue
        primitive, known = _ca_publish_right(authority, principal)
        if primitive:
            confirmed.append(primitive)
        elif names or not known:
            # Incomplete template collection can also make published names look dangling.
            unresolved.append(authority.name)
    return tuple(confirmed), tuple(unresolved)


def _ca_publish_right(
    authority: CertificateAuthority, principal: Principal
) -> tuple[str | None, bool]:
    """Return (primitive, evidence_known) for CA object write or ManageCA."""
    descriptor = authority.security_descriptor
    object_known = descriptor is not None and descriptor.access_evidence_complete
    if descriptor is not None and object_known:
        rights = _escalation_rights(
            "pKIEnrollmentService",
            _object_rights("pKIEnrollmentService", descriptor, principal),
        )
        if rights:
            return f"{authority.name} CA object ({', '.join(rights)})", True
    policy = authority.service_policy
    try:
        manage_ca = (
            ca_service_access(policy.security, principal.token_sids, CA_ACCESS_ADMIN)
            if policy is not None and policy.security is not None
            else None
        )
    except (ValueError, UnicodeError):
        manage_ca = None
    if manage_ca:
        return f"{authority.name} ManageCA", True
    return None, manage_ca is not None and object_known


def dangling_publications(snapshot: CollectionSnapshot) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Per CA, certificateTemplates names that match no collected template object."""
    known = {template.name.casefold() for template in snapshot.certificate_templates}
    result = []
    for authority in snapshot.certificate_authorities:
        names = tuple(
            sorted(
                name
                for name in authority.published_template_names
                if name.casefold() not in known
            )
        )
        if names:
            result.append((authority.name, names))
    return tuple(result)


def expected_pki_principal(snapshot: CollectionSnapshot, principal: Principal) -> bool:
    """Cert Publishers members and the collected CAs' computer accounts write PKI objects by
    design; they are CA-tier, not low-privileged, for ESC5."""
    domain_sid = snapshot.domain.domain_sid
    if domain_sid and f"{domain_sid}-{CERT_PUBLISHERS_RID}".upper() in {
        sid.upper() for sid in principal.token_sids
    }:
        return True
    if principal.principal_type is not PrincipalType.COMPUTER:
        return False
    ca_accounts = {
        authority.dns_host_name.split(".", 1)[0].casefold() + "$"
        for authority in snapshot.certificate_authorities
        if authority.dns_host_name
    }
    return principal.sam_account_name.casefold() in ca_accounts


def _object_rights(
    object_class: str,
    descriptor: SecurityDescriptor,
    principal: Principal,
    *,
    include_create_child: bool = False,
) -> tuple[str, ...]:
    rights = ACLAnalyzer.object_control_rights(
        descriptor, principal, include_create_child=include_create_child
    )
    if (
        object_class.casefold() == "pkienrollmentservice"
        and {"GenericAll", "GenericWrite", "WriteProperty (all properties)"}.isdisjoint(rights)
        and ACLAnalyzer.has_confirmed_property_write(
            descriptor, principal, CERTIFICATE_TEMPLATES_ATTRIBUTE_GUID
        )
    ):
        rights += (PUBLISH_TEMPLATES,)
    return rights


def _escalation_rights(object_class: str, rights: tuple[str, ...]) -> tuple[str, ...]:
    sensitive = object_class.casefold() in PROPERTY_SENSITIVE_CLASSES
    return tuple(
        right
        for right in rights
        if right in DIRECT_CONTROL or (sensitive and right in PROPERTY_WRITES)
    )


def templates_container_dn(configuration_naming_context: str) -> str:
    """The container a CreateChild right turns into template creation."""
    return (
        "CN=Certificate Templates,CN=Public Key Services,CN=Services,"
        f"{configuration_naming_context}"
    )


def _is_templates_container(snapshot: CollectionSnapshot, item: PKIObject) -> bool:
    expected = templates_container_dn(snapshot.domain.configuration_naming_context)
    return item.distinguished_name.casefold() == expected.casefold()


def _describe(path: ControlPath) -> str:
    text = ", ".join(path.rights)
    if path.escalation:
        return f"{text}; escalation: {', '.join(path.escalation)}"
    if path.unresolved_publication:
        return (
            f"{text}; precondition: publication rights unresolved on "
            f"{', '.join(path.unresolved_publication)}"
        )
    return f"{text}; precondition only"
