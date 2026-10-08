from __future__ import annotations

from dataclasses import replace

from ce2t.analysis.checks.esc5 import control_path
from ce2t.analysis.checks.template_exposure import pki_directory_objects
from ce2t.models import CollectionSnapshot, Finding
from ce2t.models.finding import ExploitabilityStatus as Status

SCOPE = (
    " Scope: PKI object control only; the downstream abuse, certificate issuance, "
    "and authentication were not attempted."
)


def assess_esc5(finding: Finding, snapshot: CollectionSnapshot) -> Finding:
    actor = snapshot.current_principal
    if not snapshot.complete:
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="ESC5 assessment has incomplete directory/token evidence",
        )
    item = next(
        (
            candidate
            for candidate in pki_directory_objects(snapshot)
            if candidate.distinguished_name.casefold() == finding.affected_reference.casefold()
        ),
        None,
    )
    if (
        item is None
        or item.security_descriptor is None
        or not item.security_descriptor.access_evidence_complete
    ):
        return replace(
            finding,
            exploitability=Status.UNKNOWN,
            exploitability_reason="Complete PKI object ACL evidence is unavailable; recollect",
        )
    path = control_path(snapshot, item, actor)
    if not path.rights:
        status = Status.NOT_EXPLOITABLE
        reason = f"{actor.name} has no confirmed control of this PKI object"
    elif path.escalation:
        status = Status.EXPLOITABLE
        reason = (
            f"{actor.name} can abuse this {item.object_class or 'PKI'} object via "
            f"{', '.join(path.escalation)}." + SCOPE
        )
    elif path.unresolved_publication:
        status = Status.UNKNOWN
        reason = (
            f"{actor.name} can create certificate templates, but publication rights "
            f"(CA object write or ManageCA) could not be established on "
            f"{', '.join(path.unresolved_publication)}"
        )
    elif path.creates_templates:
        status = Status.NOT_EXPLOITABLE
        reason = (
            f"{actor.name} can create certificate templates but cannot publish them: no write "
            "access to a CA enrollment object and no ManageCA on any collected CA"
        )
    else:
        status = Status.NOT_EXPLOITABLE
        reason = (
            f"{actor.name} holds {', '.join(path.rights)}; on this "
            f"{item.object_class or 'PKI'} object that is a precondition, not an escalation path"
        )
    return replace(finding, exploitability=status, exploitability_reason=reason)
