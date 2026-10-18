"""Requests a certificate from an enterprise CA. Reads the directory, never modifies it."""
from __future__ import annotations

import os
from pathlib import Path
from typing import BinaryIO

from ce2t.codecs.certificate import build_pfx, build_request, describe
from ce2t.exceptions import ConfigurationError
from ce2t.models import CertificateAuthority
from ce2t.models.certificate import Disposition
from ce2t.modules.base import Artifact, ModuleResult, ModuleRunContext
from ce2t.transport.cert_enrollment import CertificateEnroller


class CertRequestService:
    def __init__(self, enroller: CertificateEnroller | None = None) -> None:
        self._enroller = enroller or CertificateEnroller()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None:
            raise ConfigurationError("Certificate enrollment needs the connected credentials")
        values = context.values
        authority = self._authority(context, values["CA"].strip())
        # Both are joined into the newline-separated request attributes.
        template = _single_line("TEMPLATE", values["TEMPLATE"])
        upn = _single_line("UPN", values.get("UPN", ""))
        subject = values.get("SUBJECT", "").strip() or context.username.split("@")[0]
        output = Path(values["OUTPUT"].strip()).expanduser()

        # Claim the output before enrolling: if the key could not be saved afterwards it
        # would be lost, while the CA keeps the issuance on record.
        handle = _create_private(output)
        saved = False
        try:
            context.progress(f"Building request for {template} on {authority.name}")
            csr, key = build_request(subject, upn)
            outcome = self._enroller.request(
                ca_name=authority.name,
                ca_host=authority.dns_host_name,
                address=self._address(context, authority),
                template=template,
                csr=csr,
                domain=context.domain,
                credentials=context.credentials,
                upn=upn,
            )
            messages = [f"[WARNING]: {error}" for error in outcome.errors]
            if outcome.disposition is not Disposition.ISSUED or outcome.certificate is None:
                detail = f": {outcome.message}" if outcome.message else ""
                messages.append(
                    f"[WARNING]: The CA did not issue a certificate ({outcome.disposition.value}"
                    f", request {outcome.request_id}){detail}"
                )
                return ModuleResult(status="error", messages=tuple(messages))

            certificate_subject, not_after, issued_upn = describe(outcome.certificate)
            pfx = build_pfx(outcome.certificate, key, values.get("PFX_PASSWORD", ""))
            try:
                handle.write(pfx)
            except OSError as exc:
                raise ConfigurationError(
                    f"Request {outcome.request_id} was issued, but the PFX could not be "
                    f"written to {output}"
                ) from exc
            saved = True
        finally:
            handle.close()
            if not saved:
                output.unlink(missing_ok=True)

        named = f" (UPN {issued_upn})" if issued_upn else ""
        messages.append(f"Issued to {certificate_subject}{named}")
        # Issuance is persistent: restoring configuration later does not revoke this certificate.
        messages.append(
            f"Request {outcome.request_id} on {authority.name}; the certificate stays valid "
            f"until {not_after:%Y-%m-%d %H:%M UTC} unless revoked at the CA."
        )
        return ModuleResult(
            status="ok",
            messages=tuple(messages),
            artifacts=(
                Artifact(kind="PFX", path=str(output), detail=f"expires {not_after:%Y-%m-%d}"),
            ),
        )

    @staticmethod
    def _authority(context: ModuleRunContext, name: str) -> CertificateAuthority:
        snapshot = context.workspace.latest_snapshot()
        authorities = snapshot.certificate_authorities if snapshot is not None else ()
        authority = next(
            (item for item in authorities if item.name.casefold() == name.casefold()), None
        )
        if authority is None:
            known = ", ".join(sorted(item.name for item in authorities)) or "<none collected>"
            raise ConfigurationError(f"CA {name} is not in the workspace; collected: {known}")
        return authority

    @staticmethod
    def _address(context: ModuleRunContext, authority: CertificateAuthority) -> str:
        hosts = [item.strip().casefold() for item in context.ca_server.split(",") if item.strip()]
        addresses = [item.strip() for item in context.ca_address.split(",") if item.strip()]
        overrides = dict(zip(hosts, addresses, strict=False))
        return overrides.get(authority.dns_host_name.casefold(), "")


def _create_private(path: Path) -> BinaryIO:
    """Create a new file only the operator can read.

    O_EXCL never reuses an existing file, whose mode would survive, and never follows a link.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ConfigurationError(f"OUTPUT {path} already exists; choose a new path") from exc
    except OSError as exc:
        raise ConfigurationError(f"OUTPUT {path} cannot be created ({exc.strerror})") from exc
    return os.fdopen(descriptor, "wb")


def _single_line(name: str, value: str) -> str:
    value = value.strip()
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise ConfigurationError(f"{name} must not contain control characters")
    return value
