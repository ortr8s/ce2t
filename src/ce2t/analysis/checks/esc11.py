from __future__ import annotations

import hashlib

from ce2t.analysis.base_check import BaseCheck
from ce2t.analysis.checks.esc8 import relay_templates, unresolved_relay_templates
from ce2t.models import (
    CollectionSnapshot,
    Evidence,
    ExploitabilityStatus,
    Finding,
    ObjectReference,
    ReferenceRole,
)


class ESC11Check(BaseCheck):
    esc_id = "ESC11"
    name = "NTLM relay to RPC certificate enrollment (MS-ICPR)"

    def evaluate(self, snapshot: CollectionSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for authority in sorted(
            snapshot.certificate_authorities,
            key=lambda candidate: (candidate.name.casefold(), candidate.stable_id),
        ):
            policy = authority.service_policy
            # Unknown InterfaceFlags cannot establish the condition.
            if policy is None or not policy.accepts_unencrypted_rpc_requests():
                continue
            templates = relay_templates(snapshot, authority)
            unresolved = unresolved_relay_templates(snapshot, authority)
            sources = dict(policy.field_sources)
            fingerprint = hashlib.sha256(f"ESC11|{authority.stable_id}".encode()).hexdigest()
            evidence = [
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name="InterfaceFlags",
                    observed_value=f"0x{policy.interface_flags or 0:08x}; "
                    f"source={sources.get('interface_flags', '<unspecified>')}",
                    expected_secure_value="IF_ENFORCEENCRYPTICERTREQUEST (0x00000200) set",
                    explanation=(
                        "Without the flag, the ICertPassage (MS-ICPR) interface on "
                        f"{authority.dns_host_name or authority.name} accepts certificate "
                        "requests over RPC without packet privacy, so NTLM authentication "
                        "relayed to it is not bound to a signed or sealed session."
                    ),
                ),
                Evidence(
                    source_dn=authority.distinguished_name,
                    attribute_name="certificateTemplates (relay victim authentication)",
                    observed_value=",\n".join(
                        f"{template.name} ({', '.join(victims)})" for template, victims in templates
                    )
                    or "<none>",
                    expected_secure_value="Packet privacy required while such templates exist",
                    explanation=(
                        "Published authentication-capable templates without manager approval or "
                        "authorized signatures that a user or computer relay victim can enroll in."
                    ),
                ),
            ]
            if unresolved:
                evidence.append(
                    Evidence(
                        source_dn=authority.distinguished_name,
                        attribute_name="nTSecurityDescriptor (relay victim templates)",
                        observed_value=",\n".join(template.name for template in unresolved),
                        expected_secure_value="Complete template enrollment ACL evidence",
                        explanation="Missing or incomplete ACLs leave enrollment rights unknown.",
                    )
                )
            if templates:
                title = "ESC11: NTLM relay to RPC enrollment interface"
            elif unresolved:
                title = (
                    "ESC11 (unconfirmed): CA accepts unencrypted RPC requests; "
                    "template ACLs unknown"
                )
            else:
                title = "ESC11 (precondition): CA accepts unencrypted RPC enrollment requests"
            findings.append(
                Finding(
                    id=f"{snapshot.scan_id}-{fingerprint[:12]}",
                    fingerprint=fingerprint,
                    scan_id=snapshot.scan_id,
                    esc_id=self.esc_id,
                    title=title,
                    severity="high" if templates else "medium",
                    confidence="high" if templates or not unresolved else "low",
                    exploitability=ExploitabilityStatus.UNKNOWN,
                    exploitability_reason="Current-actor evaluation has not run",
                    affected_object=authority.name,
                    affected_reference=authority.distinguished_name,
                    description=(
                        "IF_ENFORCEENCRYPTICERTREQUEST is not set on the CA, so its RPC "
                        "enrollment interface accepts requests without packet privacy. "
                        "Authentication obtained from a user or computer account can "
                        "potentially be relayed over RPC to enroll a certificate for that "
                        "account, subject to enrollment rights and issuance policy."
                    ),
                    remediation=(
                        "Set the flag (certutil -config <CA> -setreg CA\\InterfaceFlags "
                        "+IF_ENFORCEENCRYPTICERTREQUEST) and restart CertSvc. Clients that "
                        "cannot use RPC packet privacy will no longer enroll over RPC."
                    ),
                    evidence=tuple(evidence),
                    # The CA and each template a relay victim can enroll in, as for ESC8.
                    related=(
                        (
                            ObjectReference(
                                role=ReferenceRole.ISSUING_CA,
                                stable_id=authority.stable_id,
                                name=authority.name,
                                distinguished_name=authority.distinguished_name,
                            ),
                            *(
                                ObjectReference(
                                    role=ReferenceRole.TEMPLATE,
                                    stable_id=template.stable_id,
                                    name=template.name,
                                    distinguished_name=template.distinguished_name,
                                )
                                for template, _ in templates
                            ),
                        )
                        if templates
                        else ()
                    ),
                    prerequisites=(
                        "The actor can induce a user or computer account other than the CA "
                        "host to authenticate to a relay host",
                        "The relay host can reach the CA's RPC endpoint",
                        "A published authentication template is enrollable by the victim account",
                        "The CA service permits enrollment by that victim account and "
                        "issues the request without manual approval",
                    ),
                    exploit_module="exploit/esc11",
                )
            )
        return findings
