from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric import rsa

from ce2t.application.ca_target import authority_address, workspace_authority
from ce2t.application.contract import Artifact, ModuleResult, ModuleRunContext
from ce2t.application.options import subject_option
from ce2t.application.outputs import (
    create_private,
    output_path,
    output_pfx_password,
    principal_file_stem,
    require_creatable,
)
from ce2t.application.represented_account import represented_account_warnings
from ce2t.codecs.certificate import (
    CertificateMapping,
    InvalidSidError,
    build_pfx,
    build_request,
    describe_mapping,
    is_encodable_oid,
    issued_application_policies,
    load_agent_pfx,
    private_key_pem,
    sid_san_uri,
    validate_sid,
)
from ce2t.codecs.pkcs7 import build_on_behalf_of_request
from ce2t.exceptions import ConfigurationError
from ce2t.models import CertificateAuthority
from ce2t.models.certificate import Disposition, EnrollmentOutcome
from ce2t.models.constants import APPLICATION_POLICY_NAMES, SZOID_NTDS_CA_SECURITY_EXT
from ce2t.transport.enrollment.enroller import WORKER_MODULES, CertificateEnroller

OID = re.compile(r"[0-2](?:\.(?:0|[1-9][0-9]*))+")
# Appended to OUTPUT for the key of a request the CA did not issue; cert/retrieve reads it.
KEY_SUFFIX = ".key.pem"
# SAN delivery channels: the CSR extension (ESC1), the request attribute (ESC6), or both.
SAN_CHANNELS = ("csr", "attribute", "both")
# cert/request options a module weakening a template forwards when it issues through here.
FORWARDED_OPTIONS = (
    "CA",
    "TEMPLATE",
    "SUBJECT",
    "UPN",
    "SID",
    "SAN",
    "PROTOCOL",
    "OUTPUT",
    "ENCRYPT_PFX",
)


class _Options(NamedTuple):
    """The request as the operator described it, parsed and validated."""

    authority: CertificateAuthority
    template: str
    upn: str
    requested_sid: str
    sid_uri: str
    channel: str
    policies: tuple[str, ...]
    requester: str
    agent: tuple[bytes, rsa.RSAPrivateKey] | None
    protocol: str
    subject: str
    output: Path
    principal: str


def forwarded_context(context: ModuleRunContext) -> ModuleRunContext:
    """The context a module that prepares a template hands to cert/request."""
    values = {
        name: context.values[name] for name in FORWARDED_OPTIONS if context.values.get(name)
    }
    return replace(context, values=values)


class CertRequestService:
    def __init__(self, enroller: CertificateEnroller | None = None) -> None:
        self._enroller = enroller or CertificateEnroller()

    def check(self, context: ModuleRunContext) -> None:
        """Refuse what run() would refuse before contacting the CA, and touch nothing.

        A module that changes the directory for the sake of this request calls it first,
        so a mistyped option costs no write.
        """
        if context.credentials is None:
            raise ConfigurationError("Certificate enrollment needs the connected credentials")
        output = self._options(context).output
        require_creatable(output)
        require_creatable(output.with_name(output.name + KEY_SUFFIX), "OUTPUT key file")

    def _options(self, context: ModuleRunContext) -> _Options:
        output_pfx_password(context)
        values = context.values
        authority = workspace_authority(context, values["CA"].strip())
        # Both are joined into the newline-separated request attributes.
        template = _single_line("TEMPLATE", values["TEMPLATE"])
        upn = _san_value("UPN", values.get("UPN", ""))
        requested_sid = _requested_sid(values)
        sid_uri = sid_san_uri(requested_sid) if requested_sid else ""
        channel = _san_channel(values)
        policies = _application_policies(values.get("APPLICATION_POLICIES", ""))
        requester = _single_line("ON_BEHALF_OF", values.get("ON_BEHALF_OF", ""))
        # Load the agent before claiming the output, so a bad PFX costs no issuance.
        agent = self._agent(values, requester)
        protocol = values.get("PROTOCOL", "icpr").strip().casefold() or "icpr"
        if protocol not in WORKER_MODULES:
            raise ConfigurationError(f"PROTOCOL must be one of {', '.join(WORKER_MODULES)}")
        subject = subject_option(values, context.username.split("@")[0])
        # Named after the account the certificate is for, unless OUTPUT says otherwise.
        principal = upn or requester or context.username
        output = output_path(context, principal, ".pfx", reserved=(KEY_SUFFIX,))
        return _Options(
            authority, template, upn, requested_sid, sid_uri, channel, policies,
            requester, agent, protocol, subject, output, principal,
        )

    def run(self, context: ModuleRunContext) -> ModuleResult:
        if context.credentials is None:
            raise ConfigurationError("Certificate enrollment needs the connected credentials")
        (
            authority, template, upn, requested_sid, sid_uri, channel, policies,
            requester, agent, protocol, subject, output, principal,
        ) = self._options(context)
        if agent is not None:
            # Said before anything is claimed or sent: the represented account, not the
            # enrollment-agent ACL, decides whether the target template can build a subject.
            for warning in represented_account_warnings(context, template, requester):
                context.progress(f"[WARNING]: {warning}")

        # Claim the output before enrolling: if the key could not be saved afterwards it
        # would be lost, while the CA keeps the issuance on record.
        handle = create_private(output)
        key_path = output.with_name(output.name + KEY_SUFFIX)
        key_handle = None
        saved = False
        # The CA may hold a request for this key, so the key is the only way to finish it.
        keep_key = False
        try:
            key_handle = create_private(key_path, "OUTPUT key file")
            context.progress(f"Requesting {template} from {authority.name} over {protocol.upper()}")
            # ESC1 carries the supplied names in the CSR SAN; ESC6 carries them in the
            # request attributes. The channel decides where the UPN and SID URI go.
            in_csr = channel in {"csr", "both"}
            csr, key = build_request(
                subject,
                upn if in_csr else "",
                policies,
                sid_uri if in_csr else "",
            )
            if agent is not None:
                # The CA reads the account from the request, not from the authenticated session.
                csr = build_on_behalf_of_request(csr, requester, *agent)
            # Written before the CSR is sent: a request the CA keeps but does not issue is
            # only worth retrieving later while this key survives. If it cannot be saved,
            # fail before enrolling so the CA records no request whose key is already lost.
            try:
                key_handle.write(private_key_pem(key))
                key_handle.close()
            except OSError as exc:
                raise ConfigurationError(
                    f"The request key could not be written to {key_path}"
                ) from exc
            # Once submission starts, even an interruption can leave a request at the CA.
            keep_key = True
            outcome = self._enroller.request(
                ca_name=authority.name,
                ca_host=authority.dns_host_name,
                address=authority_address(context, authority),
                template=template,
                csr=csr,
                domain=context.domain,
                credentials=context.credentials,
                upn=upn,
                sid_uri=sid_uri,
                san_channel=channel,
                protocol=protocol,
            )
            messages = [f"[WARNING]: {error}" for error in outcome.errors]
            if outcome.disposition is not Disposition.ISSUED or outcome.certificate is None:
                detail = f": {outcome.message}" if outcome.message else ""
                messages.append(
                    f"[WARNING]: The CA did not issue a certificate ({outcome.label}"
                    f", request {outcome.request_id}){detail}"
                )
                messages.extend(
                    _unissued_messages(authority.name, outcome, key_path, output, protocol)
                )
                return ModuleResult(
                    # Pending and denied requests can still be issued at the CA, so the run
                    # reports what is left to do; a rejected or timed-out request is a dead end.
                    status=(
                        "pending"
                        if outcome.disposition in {Disposition.PENDING, Disposition.DENIED}
                        else "error"
                    ),
                    messages=tuple(messages),
                    artifacts=(
                        Artifact(
                            kind="KEY",
                            path=str(key_path),
                            detail=f"request {outcome.request_id} on {authority.name}",
                            principal=principal,
                        ),
                    ),
                )

            try:
                pfx = build_pfx(outcome.certificate, key, output_pfx_password(context))
            except ValueError as exc:
                raise ConfigurationError(
                    f"Request {outcome.request_id} was issued, but the PFX could not be "
                    f"built; the request key is kept at {key_path}"
                ) from exc
            try:
                handle.write(pfx)
                handle.close()
            except OSError as exc:
                raise ConfigurationError(
                    f"Request {outcome.request_id} was issued, but the PFX could not be "
                    f"written to {output}; the request key is kept at {key_path}"
                ) from exc
            saved = True
            keep_key = False
            # Reading the issued certificate happens after the key is saved: a certificate
            # this tool cannot describe must not cost the key to one the CA has on record.
            mapping = describe_mapping(outcome.certificate)
            certificate_subject, not_after, issued_upn = (
                mapping.subject,
                mapping.not_after,
                mapping.upn,
            )
            messages.extend(_policy_messages(policies, outcome.certificate))
            messages.extend(_mapping_messages(upn, requested_sid, mapping))
        finally:
            try:
                handle.close()
            finally:
                try:
                    if key_handle is not None:
                        key_handle.close()
                finally:
                    if not saved:
                        output.unlink(missing_ok=True)
                    # Only remove a key file claimed by this run.
                    if key_handle is not None and not keep_key:
                        key_path.unlink(missing_ok=True)

        output = _named_after_issuance(context, output, mapping, principal)
        messages.append(f"Issued to {mapping.identity_label}")
        # Issuance is persistent: restoring configuration later does not revoke this certificate.
        messages.append(
            f"Request {outcome.request_id} on {authority.name}; the certificate stays valid "
            f"until {not_after:%Y-%m-%d %H:%M UTC} unless revoked at the CA."
        )
        return ModuleResult(
            status="ok",
            messages=tuple(messages),
            artifacts=(
                Artifact(
                    kind="PFX",
                    path=str(output),
                    detail=f"expires {not_after:%Y-%m-%d}",
                    principal=issued_upn or certificate_subject,
                ),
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


def _unissued_messages(
    ca_name: str,
    outcome: EnrollmentOutcome,
    key_path: Path,
    output: Path,
    protocol: str,
) -> list[str]:
    """What the operator still holds, and what would finish the request."""
    messages = [f"The private key is kept at {key_path} (0600); without it the request is lost."]
    if not outcome.request_id:
        # A timeout or transport failure leaves the CA's record unknown from here.
        messages.append(
            f"The CA reported no request id, so whether {ca_name} recorded a request is "
            "unknown; check the CA's pending requests before requesting again."
        )
        return messages
    if outcome.disposition is Disposition.PENDING:
        messages.append(
            f"Request {outcome.request_id} is pending a certificate manager's approval."
        )
    elif outcome.disposition is Disposition.DENIED:
        messages.append(
            f"Request {outcome.request_id} was denied; an officer can resubmit it, and a "
            "denied request needs the CA administrator (ManageCA) to do so."
        )
    else:
        # FAILED: the CA evaluated the request and rejected it (its reason is in the
        # disposition message above, e.g. the policy module). Unlike a pending request it
        # will not be issued on its own, so the kept key cannot complete it and neither
        # cert/retrieve nor cert/resubmit helps; a changed request must be sent instead.
        messages.append(
            f"Request {outcome.request_id} was rejected by the CA, not left pending; it will "
            "not be issued on its own, so the kept key cannot complete it and neither "
            "cert/retrieve nor cert/resubmit will change that. Adjust the request (template, "
            "SAN, or the enrolling account) and send it again."
        )
        return messages
    messages.append(
        "Use cert/resubmit with this CA and REQUEST_ID to resubmit it with the "
        "connected account's CA management permissions; review its DRY_RUN plan first."
    )
    messages.append(
        f"Retrieve it once it is issued: cert/retrieve CA={ca_name} "
        f"REQUEST_ID={outcome.request_id} KEY={key_path} OUTPUT={output} PROTOCOL={protocol}"
    )
    return messages


def _application_policies(value: str) -> tuple[str, ...]:
    """Resolve a comma-separated list of application policy OIDs or Windows display names."""
    by_name = {name.casefold(): oid for oid, name in APPLICATION_POLICY_NAMES.items()}
    policies = []
    for item in (part.strip() for part in value.split(",")):
        if not item:
            continue
        oid = by_name.get(item.casefold(), item)
        # The shape alone admits OIDs that cannot be encoded, such as 1.40.
        if not OID.fullmatch(oid) or not is_encodable_oid(oid):
            raise ConfigurationError(
                f"APPLICATION_POLICIES entry '{item}' is neither a dotted OID nor one of: "
                f"{', '.join(sorted(APPLICATION_POLICY_NAMES.values()))}"
            )
        # A policy may be named once in the extension (RFC 5280 4.2.1.4).
        if oid not in policies:
            policies.append(oid)
    return tuple(policies)


def _policy_messages(requested: tuple[str, ...], certificate: bytes) -> list[str]:
    """Say which requested application policies the issued certificate carries (ESC15)."""
    if not requested:
        return []
    try:
        issued = issued_application_policies(certificate)
    except ValueError:
        return [
            "[WARNING]: The application policies extension of the issued certificate could "
            "not be read, so whether it carries the requested policies is unknown"
        ]
    messages = []
    kept = [oid for oid in requested if oid in issued]
    dropped = [oid for oid in requested if oid not in issued]
    if kept:
        messages.append(
            f"The issued certificate carries the requested application {_policies(kept)}"
        )
    if dropped:
        # A CA carrying the CVE-2024-49019 fix drops requester-supplied policies.
        messages.append(
            "[WARNING]: The CA issued the certificate without the requested application "
            f"{_policies(dropped)}; it enforces the template policies instead"
        )
    return messages


def _policies(oids: list[str]) -> str:
    noun = "policies" if len(oids) > 1 else "policy"
    return f"{noun} {', '.join(_policy_label(oid) for oid in oids)}"


def _policy_label(oid: str) -> str:
    name = APPLICATION_POLICY_NAMES.get(oid)
    return f"{name} ({oid})" if name else oid


def _single_line(name: str, value: str) -> str:
    value = value.strip()
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise ConfigurationError(f"{name} must not contain control characters")
    return value


def _san_value(name: str, value: str) -> str:
    """A SAN name-value with no character that could inject a second request-attribute field."""
    value = _single_line(name, value)
    if "&" in value:
        raise ConfigurationError(
            f"{name} must not contain '&'; it separates SAN request-attribute fields"
        )
    return value


def _requested_sid(values: Mapping[str, str]) -> str:
    """Validate the operator-supplied SID, or return "" when none was given."""
    raw = values.get("SID", "").strip()
    if not raw:
        return ""
    try:
        return validate_sid(raw)
    except InvalidSidError as exc:
        raise ConfigurationError(str(exc)) from exc


def _san_channel(values: Mapping[str, str]) -> str:
    channel = values.get("SAN", "both").strip().casefold() or "both"
    if channel not in SAN_CHANNELS:
        raise ConfigurationError(f"SAN must be one of {', '.join(SAN_CHANNELS)}")
    return channel


def _named_after_issuance(
    context: ModuleRunContext, output: Path, mapping: CertificateMapping, requested: str
) -> Path:
    """Move a default output to the identity the CA issued to, which may not be the requested one.
    """
    issued = mapping.upn or mapping.common_name
    if not issued or context.values.get("OUTPUT", "").strip():
        return output
    if principal_file_stem(issued, context.domain) == principal_file_stem(
        requested, context.domain
    ):
        return output
    target = output_path(context, issued, ".pfx")
    try:
        output.rename(target)
    except OSError:
        # The certificate is already saved under the claimed name, which the run reports.
        return output
    return target


def _mapping_messages(
    requested_upn: str, requested_sid: str, mapping: CertificateMapping
) -> list[str]:
    """Report issued SID mappings and security-extension precedence, without proving login."""
    messages: list[str] = []
    if requested_upn and mapping.upn != requested_upn:
        if mapping.upn:
            messages.append(
                f"[WARNING]: the issued certificate carries UPN {mapping.upn}, not the "
                f"requested {requested_upn}. The template builds the subject alternative "
                "name from the directory, so the supplied name was ignored"
            )
        else:
            messages.append(
                f"[WARNING]: requested UPN {requested_upn}, but the issued certificate "
                "carries none. The template built the subject from the directory, or the "
                "CA refused the supplied name"
            )
    san_sid = mapping.san_uri_sid
    extension_sid = mapping.security_extension_sid
    if requested_sid:
        if not san_sid:
            messages.append(
                f"[WARNING]: requested SID {requested_sid} in the SAN URI, but the issued "
                "certificate carries no such URI; the CA dropped it, so the ESC1/ESC6 "
                "supplied-SAN path is not in effect"
            )
        elif san_sid != requested_sid:
            messages.append(
                f"[WARNING]: the SAN URI SID {san_sid} differs from the requested "
                f"{requested_sid}; the CA rewrote it"
            )
        else:
            messages.append(f"SAN URI carries the requested SID {san_sid}.")
    elif san_sid:
        messages.append(f"The issued certificate carries a SAN URI SID {san_sid}.")

    if extension_sid:
        # Per MS-PKCA 3.1.5.2.1.6 the KDC checks the security-extension SID and a SAN URI
        # does not override a conflicting one, so this blocks the SID-SAN path.
        conflict = san_sid and extension_sid != san_sid
        messages.append(
            f"[WARNING]: the certificate also carries szOID_NTDS_CA_SECURITY_EXT "
            f"({SZOID_NTDS_CA_SECURITY_EXT}) with SID {extension_sid}"
            + (
                f", which conflicts with the SAN URI SID {san_sid}. The KDC checks this "
                "SID against the account the certificate maps to, and the SAN URI does not "
                "override it, so authentication fails with KDC_ERR_CERTIFICATE_MISMATCH "
                "instead of mapping to the SAN URI SID"
                if conflict
                else ". A domain controller maps on this SID, so the SAN URI SID only "
                "matters where this extension is absent (ESC9 template or ESC16 CA)"
            )
        )
    elif mapping.security_extension_unreadable:
        messages.append(
            "[WARNING]: the certificate carries szOID_NTDS_CA_SECURITY_EXT "
            f"({SZOID_NTDS_CA_SECURITY_EXT}) but no SID could be read from it; whether it "
            "overrides the SAN URI SID is unknown from here"
        )
    if requested_sid or san_sid:
        messages.append(
            "Issuance does not confirm authentication; verify the mapping with cert/auth "
            "(it fails if strong binding enforcement rejects the certificate)."
        )
    return messages
