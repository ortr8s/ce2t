from __future__ import annotations

from dataclasses import replace

from ce2t.analysis.checks.esc6 import ca_admits
from ce2t.analysis.checks.esc8 import (
    relay_endpoints,
    relay_status,
    relay_templates,
    relay_victims,
    unresolved_relay_templates,
)
from ce2t.models import CollectionSnapshot, Finding
from ce2t.models.finding import ExploitabilityStatus as Status

SCOPE = (
    " Scope: endpoint authentication behaviour, template/CA enrollment rights and CA "
    "issuance policy only; no account was induced to authenticate, nothing was relayed, "
    "and the relay host must be reachable by the victim."
)


def assess_esc8(finding: Finding, snapshot: CollectionSnapshot) -> Finding:
    authority = next(
        (
            candidate
            for candidate in snapshot.certificate_authorities
            if candidate.distinguished_name.casefold() == finding.affected_reference.casefold()
        ),
        None,
    )
    if not snapshot.complete or authority is None:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="ESC8 assessment has incomplete directory/token evidence",
        )
    endpoints = relay_endpoints(snapshot, authority)
    relayable = [endpoint.url for endpoint in endpoints if relay_status(endpoint)]
    templates = relay_templates(snapshot, authority)
    unresolved_templates = unresolved_relay_templates(snapshot, authority)
    policy = authority.service_policy
    admitted_victims = {
        name for name, token in relay_victims(snapshot) if ca_admits(authority, token) is True
    }
    confirmed_templates = [
        (template, tuple(name for name in victims if name in admitted_victims))
        for template, victims in templates
        if admitted_victims.intersection(victims)
    ]
    status = Status.UNKNOWN
    if not templates and not unresolved_templates:
        status = Status.NOT_EXPLOITABLE
        reason = (
            f"No authentication template published on {authority.name} has an enrollment "
            "path for the assessed domain user, computer or controller victim classes"
        )
    elif policy is None or not policy.uses_default_policy_module():
        reason = f"CA issuance policy on {authority.name} is unavailable or unsupported"
    elif policy.requires_pending_approval():
        status = Status.NOT_EXPLOITABLE
        reason = f"{authority.name} policy requires pending/manual approval"
    elif policy.issues_automatically() is False:
        status = Status.NOT_EXPLOITABLE
        reason = f"{authority.name} policy does not permit automatic issuance"
    elif policy.issues_automatically() is None:
        reason = f"CA request disposition on {authority.name} is not confirmed automatic issuance"
    elif not templates:
        names = ", ".join(template.name for template in unresolved_templates)
        reason = f"Template enrollment ACL evidence is missing or incomplete for {names}"
    elif not confirmed_templates:
        reason = (
            f"CA enrollment rights on {authority.name} could not be established for "
            "victim accounts with template enrollment rights"
        )
    elif not relayable:
        unresolved = ", ".join(
            endpoint.url for endpoint in endpoints if relay_status(endpoint) is None
        )
        reason = f"Extended Protection on {unresolved} could not be established"
    else:
        status = Status.EXPLOITABLE
        enrollable = ", ".join(
            f"{template.name} ({', '.join(victims)})"
            for template, victims in confirmed_templates
        )
        reason = (
            f"NTLM relayed to {', '.join(relayable)} is accepted without channel binding, and "
            f"a relay victim has template and CA enrollment rights for {enrollable}; "
            f"{authority.name} policy permits automatic issuance." + SCOPE
        )
    return replace(finding, exploitability=status, exploitability_reason=reason)
