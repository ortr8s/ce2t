from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from ce2t.application.outputs import create_private
from ce2t.codecs.certificate import (
    CertificateMapping,
    build_pfx,
    describe_mapping,
    load_private_key_pem,
)
from ce2t.exceptions import ConfigurationError
from ce2t.models import CertificateAuthority
from ce2t.models.certificate import Disposition
from ce2t.modules.base import Artifact, ModuleResult, ModuleRunContext
from ce2t.transport.cert_enrollment import WORKER_MODULES, CertificateEnroller


class CertRetrieveService:
    """Finish a request the CA kept: fetch it by id and pair it with the saved key."""

    def __init__(self, enroller: CertificateEnroller | None = None) -> None:
        self._enroller = enroller or CertificateEnroller()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None:
            raise ConfigurationError("Certificate retrieval needs the connected credentials")
        values = context.values
        authority = self._authority(context, values["CA"].strip())
        request_id = _request_id(values)
        protocol = values.get("PROTOCOL", "icpr").strip().casefold() or "icpr"
        if protocol not in WORKER_MODULES:
            raise ConfigurationError(f"PROTOCOL must be one of {', '.join(WORKER_MODULES)}")
        # Load the key before claiming the output, so a bad key file costs no retrieval.
        key = self._load_key(values["KEY"].strip())
        output = Path(values["OUTPUT"].strip()).expanduser()

        handle = create_private(output)
        saved = False
        try:
            context.progress(
                f"Retrieving request {request_id} from {authority.name} over {protocol.upper()}"
            )
            outcome = self._enroller.retrieve(
                ca_name=authority.name,
                ca_host=authority.dns_host_name,
                address=self._address(context, authority),
                request_id=request_id,
                domain=context.domain,
                credentials=context.credentials,
                protocol=protocol,
            )
            messages = [f"[WARNING]: {error}" for error in outcome.errors]
            if outcome.disposition is not Disposition.ISSUED or outcome.certificate is None:
                messages.append(
                    f"[WARNING]: Request {request_id} is not issued "
                    f"({outcome.disposition.value}); the key at {values['KEY'].strip()} is "
                    "kept, so retrieve again once a manager approves or an officer issues it"
                )
                return ModuleResult(status="pending", messages=tuple(messages))

            try:
                pfx = build_pfx(outcome.certificate, key, values.get("PFX_PASSWORD", ""))
            except ValueError as exc:
                # The saved key must be the one this request was made with.
                raise ConfigurationError(
                    f"The KEY does not match request {request_id}'s certificate; "
                    "supply the key cert/request kept for this request"
                ) from exc
            try:
                handle.write(pfx)
            except OSError as exc:
                raise ConfigurationError(
                    f"Request {request_id} was retrieved, but the PFX could not be "
                    f"written to {output}"
                ) from exc
            saved = True
            mapping = describe_mapping(outcome.certificate)
        finally:
            handle.close()
            if not saved:
                output.unlink(missing_ok=True)

        messages.extend(_mapping_messages(mapping))
        named = f" (UPN {mapping.upn})" if mapping.upn else ""
        messages.append(f"Retrieved {mapping.subject}{named} for request {request_id}")
        messages.append(
            f"The certificate stays valid until {mapping.not_after:%Y-%m-%d %H:%M UTC} "
            "unless revoked at the CA."
        )
        return ModuleResult(
            status="ok",
            messages=tuple(messages),
            artifacts=(
                Artifact(
                    kind="PFX",
                    path=str(output),
                    detail=f"expires {mapping.not_after:%Y-%m-%d}",
                ),
            ),
        )

    @staticmethod
    def _load_key(path: str) -> rsa.RSAPrivateKey:
        try:
            data = Path(path).expanduser().read_bytes()
        except OSError as exc:
            raise ConfigurationError(f"KEY could not be read from {path}") from exc
        try:
            return load_private_key_pem(data)
        except ValueError as exc:
            raise ConfigurationError(f"KEY {path} is not a usable RSA private key") from exc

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


def _request_id(values: Mapping[str, str]) -> int:
    raw = values.get("REQUEST_ID", "").strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError("REQUEST_ID must be a positive integer") from exc
    if value <= 0:
        raise ConfigurationError("REQUEST_ID must be a positive integer")
    return value


def _mapping_messages(mapping: CertificateMapping) -> list[str]:
    """Report the identity the retrieved certificate carries, as cert/request does."""
    messages: list[str] = []
    if mapping.san_uri_sid:
        messages.append(f"The certificate carries a SAN URI SID {mapping.san_uri_sid}.")
    if mapping.security_extension_sid:
        messages.append(
            f"The certificate carries szOID_NTDS_CA_SECURITY_EXT SID "
            f"{mapping.security_extension_sid}."
        )
    messages.append(
        "Issuance does not confirm authentication; verify the mapping with cert/auth."
    )
    return messages
