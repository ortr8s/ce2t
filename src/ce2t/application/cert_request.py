from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from ce2t.application.outputs import create_private
from ce2t.codecs.certificate import (
    build_pfx,
    build_request,
    describe,
    issued_application_policies,
    load_agent_pfx,
)
from ce2t.codecs.pkcs7 import build_on_behalf_of_request
from ce2t.exceptions import ConfigurationError
from ce2t.models import CertificateAuthority
from ce2t.models.certificate import Disposition
from ce2t.models.constants import APPLICATION_POLICY_NAMES
from ce2t.modules.base import Artifact, ModuleResult, ModuleRunContext
from ce2t.transport.cert_enrollment import WORKER_MODULES, CertificateEnroller

OID = re.compile(r"[0-2](?:\.(?:0|[1-9][0-9]*))+")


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
        policies = _application_policies(values.get("APPLICATION_POLICIES", ""))
        requester = _single_line("ON_BEHALF_OF", values.get("ON_BEHALF_OF", ""))
        # Load the agent before claiming the output, so a bad PFX costs no issuance.
        agent = self._agent(values, requester)
        protocol = values.get("PROTOCOL", "icpr").strip().casefold() or "icpr"
        if protocol not in WORKER_MODULES:
            raise ConfigurationError(f"PROTOCOL must be one of {', '.join(WORKER_MODULES)}")
        subject = values.get("SUBJECT", "").strip() or context.username.split("@")[0]
        output = Path(values["OUTPUT"].strip()).expanduser()

        # Claim the output before enrolling: if the key could not be saved afterwards it
        # would be lost, while the CA keeps the issuance on record.
        handle = create_private(output)
        saved = False
        try:
            context.progress(f"Requesting {template} from {authority.name} over {protocol.upper()}")
            csr, key = build_request(subject, upn, policies)
            if agent is not None:
                # The CA reads the account from the request, not from the authenticated session.
                csr = build_on_behalf_of_request(csr, requester, *agent)
            outcome = self._enroller.request(
                ca_name=authority.name,
                ca_host=authority.dns_host_name,
                address=self._address(context, authority),
                template=template,
                csr=csr,
                domain=context.domain,
                credentials=context.credentials,
                upn=upn,
                protocol=protocol,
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
            # A CA carrying the CVE-2024-49019 fix drops requester-supplied policies (ESC15).
            issued = issued_application_policies(outcome.certificate)
            dropped = [oid for oid in policies if oid not in issued]
            if dropped:
                messages.append(
                    "[WARNING]: The CA issued the certificate without the requested application "
                    f"{'policies' if len(dropped) > 1 else 'policy'} "
                    f"{', '.join(_policy_label(oid) for oid in dropped)}; it enforces the "
                    "template policies instead"
                )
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
    def _agent(
        values: Mapping[str, str], requester: str
    ) -> tuple[bytes, rsa.RSAPrivateKey] | None:
        """Load the enrollment agent's certificate and key when requesting for another account."""
        path = values.get("AGENT_PFX", "").strip()
        if not requester:
            if path:
                raise ConfigurationError("AGENT_PFX applies only with ON_BEHALF_OF set")
            return None
        if not path:
            raise ConfigurationError(
                "ON_BEHALF_OF needs AGENT_PFX, the enrollment agent's PKCS#12"
            )
        try:
            data = Path(path).expanduser().read_bytes()
        except OSError as exc:
            raise ConfigurationError(f"AGENT_PFX could not be read from {path}") from exc
        try:
            return load_agent_pfx(data, values.get("AGENT_PFX_PASSWORD", ""))
        except ValueError as exc:
            raise ConfigurationError(
                f"AGENT_PFX {path} is not a PKCS#12 holding a certificate and RSA key, "
                "or the passphrase is wrong"
            ) from exc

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


def _application_policies(value: str) -> tuple[str, ...]:
    """Resolve a comma-separated list of application policy OIDs or Windows display names."""
    by_name = {name.casefold(): oid for oid, name in APPLICATION_POLICY_NAMES.items()}
    policies = []
    for item in (part.strip() for part in value.split(",")):
        if not item:
            continue
        oid = by_name.get(item.casefold(), item)
        if not OID.fullmatch(oid):
            raise ConfigurationError(
                f"APPLICATION_POLICIES entry '{item}' is neither a dotted OID nor one of: "
                f"{', '.join(sorted(APPLICATION_POLICY_NAMES.values()))}"
            )
        policies.append(oid)
    return tuple(policies)


def _policy_label(oid: str) -> str:
    name = APPLICATION_POLICY_NAMES.get(oid)
    return f"{name} ({oid})" if name else oid


def _single_line(name: str, value: str) -> str:
    value = value.strip()
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise ConfigurationError(f"{name} must not contain control characters")
    return value
