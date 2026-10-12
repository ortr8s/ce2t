from __future__ import annotations

from dataclasses import replace

from ce2t.analysis.checks.esc8 import relay_endpoints, relay_status, relay_templates
from ce2t.models import CollectionSnapshot, Finding
from ce2t.models.finding import ExploitabilityStatus as Status

SCOPE = (
    " Scope: endpoint authentication behaviour and template ACLs only; no computer was "
    "coerced, nothing was relayed, and the relay host must be reachable by the victim."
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
    status = Status.UNKNOWN
    if not templates:
        status = Status.NOT_EXPLOITABLE
        reason = (
            f"No authentication template published on {authority.name} is enrollable by a "
            "coerced computer account"
        )
    elif not relayable:
        unresolved = ", ".join(
            endpoint.url for endpoint in endpoints if relay_status(endpoint) is None
        )
        reason = f"Extended Protection on {unresolved} could not be established"
    else:
        status = Status.EXPLOITABLE
        enrollable = ", ".join(
            f"{template.name} ({', '.join(victims)})" for template, victims in templates
        )
        reason = (
            f"NTLM relayed to {', '.join(relayable)} is accepted without channel binding, and "
            f"a coerced computer can enroll in {enrollable}." + SCOPE
        )
    return replace(finding, exploitability=status, exploitability_reason=reason)
