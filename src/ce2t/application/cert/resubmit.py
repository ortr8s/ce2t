from __future__ import annotations

from ce2t.application.ca_target import authority_address, workspace_authority
from ce2t.application.contract import ModuleResult, ModuleRunContext
from ce2t.application.options import boolean_option, request_id_option
from ce2t.exceptions import ConfigurationError
from ce2t.transport.enrollment.admin import CertificateAdministrator

DISPOSITIONS = {2: "denied", 3: "issued", 5: "pending"}
STATUS_DETAILS = {
    0x80070005: "Access denied; check CA management rights and officer restrictions.",
    0x80094003: (
        "The request is not pending or denied, or it is denied and the caller lacks ManageCA."
    ),
    0x80094004: "The request ID was not found on this CA.",
}


class CertResubmitService:
    def __init__(self, administrator: CertificateAdministrator | None = None) -> None:
        self._administrator = administrator or CertificateAdministrator()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None:
            raise ConfigurationError("Request resubmission needs the connected credentials")
        authority = workspace_authority(context, context.values["CA"].strip())
        request_id = request_id_option(context.values)
        dry_run = boolean_option(context.values, "DRY_RUN", default=True)
        messages = [
            f"Plan for request {request_id} on {authority.name}",
            f"  Actor:    {context.credentials.username}",
            "  Right:    ManageCertificates is required, and ManageCA as well for a denied "
            "request; the CA checks these permissions and officer restrictions when the "
            "call runs",
            f"  Resubmit: request {request_id} over MS-CSRA",
        ]
        if dry_run:
            messages.append("Set DRY_RUN false to execute.")
            return ModuleResult(status="dry-run", messages=tuple(messages))
        # The plan is the dry run's output; a real run reports only what it did.
        messages = []

        context.progress(f"Resubmitting request {request_id} on {authority.name} over MS-CSRA")
        outcome = self._administrator.resubmit(
            ca_name=authority.name,
            ca_host=authority.dns_host_name,
            address=authority_address(context, authority),
            request_id=request_id,
            domain=context.domain,
            credentials=context.credentials,
        )
        messages.extend(f"[WARNING]: {error}" for error in outcome.errors)
        code = outcome.disposition
        if code is None:
            messages.append(
                "[WARNING]: The CA outcome is unconfirmed; the request may already have been "
                "processed. Check its state or use cert/retrieve before resubmitting again."
            )
            return ModuleResult(status="error", messages=tuple(messages))

        label = DISPOSITIONS.get(code, "error")
        messages.append(
            f"Request {request_id} on {authority.name}: {label} "
            f"(ResubmitRequest disposition 0x{code:08x})."
        )
        if code == 3:
            messages.extend((
                "Retrieve the certificate with cert/retrieve using the same CA and REQUEST_ID, "
                "the saved KEY and an OUTPUT path.",
                "Issuance persists at the CA; exploit/rollback does not revoke the certificate.",
            ))
        elif code == 5:
            messages.append("The CA left the request pending; no issuance was confirmed.")
        else:
            messages.append(
                "[WARNING]: " + STATUS_DETAILS.get(
                    code, "The CA did not confirm issuance; check its request status and policy."
                )
            )
        status = "ok" if code == 3 else "pending" if code == 5 else "error"
        return ModuleResult(
            status="error" if outcome.errors else status, messages=tuple(messages)
        )
