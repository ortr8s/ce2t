from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from ce2t.application.ca_target import authority_address, workspace_authority
from ce2t.application.cert.request import KEY_SUFFIX
from ce2t.application.contract import Artifact, ModuleResult, ModuleRunContext
from ce2t.application.options import request_id_option
from ce2t.application.outputs import (
    create_private,
    named_after_issuance,
    output_path,
    output_pfx_password,
)
from ce2t.codecs.certificate import (
    CertificateMapping,
    build_pfx,
    describe_mapping,
    load_private_key_pem,
)
from ce2t.exceptions import ConfigurationError
from ce2t.models.certificate import Disposition
from ce2t.transport.enrollment.enroller import WORKER_MODULES, CertificateEnroller


class CertRetrieveService:
    """Finish a request the CA kept: fetch it by id and pair it with the saved key."""

    def __init__(self, enroller: CertificateEnroller | None = None) -> None:
        self._enroller = enroller or CertificateEnroller()

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None:
            raise ConfigurationError("Certificate retrieval needs the connected credentials")
        values = context.values
        password = output_pfx_password(context)
        authority = workspace_authority(context, values["CA"].strip())
        request_id = request_id_option(values)
        protocol = values.get("PROTOCOL", "icpr").strip().casefold() or "icpr"
        if protocol not in WORKER_MODULES:
            raise ConfigurationError(f"PROTOCOL must be one of {', '.join(WORKER_MODULES)}")
        # Load the key before claiming the output, so a bad key file costs no retrieval.
        key_path = values["KEY"].strip()
        key = self._load_key(key_path)
        claimed_for = ""
        if not values.get("OUTPUT", "").strip() and key_path.endswith(KEY_SUFFIX):
            # The key lies beside the PFX path cert/request meant for this request. That
            # path is the operator's own directory, so it keeps the name they can see.
            output = Path(key_path.removesuffix(KEY_SUFFIX)).expanduser()
        else:
            claimed_for = f"request_{request_id}"
            output = output_path(context, claimed_for, ".pfx")

        handle = create_private(output)
        saved = False
        try:
            context.progress(
                f"Retrieving request {request_id} from {authority.name} over {protocol.upper()}"
            )
            outcome = self._enroller.retrieve(
                ca_name=authority.name,
                ca_host=authority.dns_host_name,
                address=authority_address(context, authority),
                request_id=request_id,
                domain=context.domain,
                credentials=context.credentials,
                protocol=protocol,
            )
            messages = [f"[WARNING]: {error}" for error in outcome.errors]
            if outcome.disposition is not Disposition.ISSUED or outcome.certificate is None:
                pending = outcome.disposition in {Disposition.PENDING, Disposition.DENIED}
                detail = f": {outcome.message}" if outcome.message else ""
                messages.append(
                    f"[WARNING]: Request {request_id} returned {outcome.label}"
                    f"{detail}; the key at {values['KEY'].strip()} is kept. "
                    + (
                        "Retrieve again once the request is issued at the CA."
                        if pending
                        else "Retrieval did not return a certificate; its issuance state "
                        "cannot be confirmed from this response."
                    )
                )
                return ModuleResult(
                    status="pending" if pending else "error",
                    messages=tuple(messages),
                )

            try:
                pfx = build_pfx(outcome.certificate, key, password)
            except ValueError as exc:
                # The saved key must be the one this request was made with.
                raise ConfigurationError(
                    f"The KEY does not match request {request_id}'s certificate; "
                    "supply the key cert/request kept for this request"
                ) from exc
            try:
                handle.write(pfx)
                handle.close()
            except OSError as exc:
                raise ConfigurationError(
                    f"Request {request_id} was retrieved, but the PFX could not be "
                    f"written to {output}"
                ) from exc
            saved = True
            mapping = describe_mapping(outcome.certificate)
        finally:
            try:
                handle.close()
            finally:
                if not saved:
                    output.unlink(missing_ok=True)

        if claimed_for:
            output = named_after_issuance(context, output, mapping, claimed_for)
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
                    principal=mapping.upn or mapping.subject,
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
        except (ValueError, TypeError) as exc:
            raise ConfigurationError(f"KEY {path} is not a usable RSA private key") from exc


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
