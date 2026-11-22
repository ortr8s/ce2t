# Assessment semantics

`scan/all` scopes CA-dependent findings to one selected CA and the authenticated
account. `connect` chooses the only published CA or asks for a choice; an explicit
`CA_HOST_NAME` selects its DNS host. Run another scan after changing that selection.
For Kerberos, the actor comes from the cache principal even when `USERNAME` is unset.
Using base64, a ccache file or a loot number does not change the assessment identity.

ESC4 reports low-privileged template control through ownership, WriteDacl,
WriteOwner, full control, and unrestricted property writes. It also recognizes
write access to `msPKI-Certificate-Name-Flag` when the other ESC1 template and
enrollment conditions already hold. Other attribute-specific/property-set paths
are not currently expanded. Unpublished templates retain a control finding;
their certificate escalation status is `not_exploitable`. For published templates,
the evaluator checks whether the actor can establish template enrollment and ESC1
issuance settings, then checks CA service enrollment and default-policy issuance
on each publishing CA. DACL control can establish template enrollment; property
write access alone cannot. A WriteOwner path is assessed against OWNER RIGHTS ACEs
before assuming that ownership permits DACL changes. CA-level approval requirements
cannot be removed through template control.

`exploitable` for ESC4 means the supported ESC4 -> ESC1 configuration path is
permitted, not that an attack succeeded. Template changes, certificate requests,
certificate trust, and final authentication/identity mapping are not exercised.
A known block produces `not_exploitable`; missing, malformed, custom-policy, or
incomplete evidence remains `unknown`. One permitting publishing CA is sufficient;
a denied CA does not hide an unknown or permitting alternative. The assessment
records template capability and per-CA evidence for offline reanalysis. No directory
modifications are made.

ACL evaluation preserves inheritance-only ACEs, applies Windows generic-right
mappings, and respects owner-rights overrides. Unsupported DACL ACE types cause
an explicit collection error. Old workspace snapshots that lack inheritance
metadata load as incomplete and require recollection for ACL analysis; existing
stored findings remain available. ESC4 ACL metadata fits the existing SQLite JSON
columns. ESC3 verification adds an additive schema-v3 migration for CA service
policy evidence and represented-user context; older scans remain readable.

Endpoint collection normalizes CES metadata published in Active Directory and probes
HTTP(S) enrollment endpoints for NTLM and Extended Protection for Authentication.
With a Kerberos session, the probe records anonymous NTLM advertisement but skips
authenticated HTTPS EPA tests, because a ccache is not an NTLM password or hash.
Missing EPA evidence remains unknown.

The scan does not enroll certificates or modify directory objects or CA policy.
Remote Registry recovery can temporarily change service state/startup type and
attempts restoration after collection; see [CA collection](esc3-verification.md).

ESC1/ESC2/ESC13/ESC15/ESC17 enrollment assessment checks both the template ACL and
each publishing CA's service ACL and issuance policy. Manual approval or denied
CA enrollment blocks that path; missing or unsupported evidence remains `unknown`.
One permitting CA is sufficient, while a denied CA does not hide an unknown alternative.
ESC15 additionally remains unknown until its patch prerequisite can be established.
Partial CA reads preserve older findings when the fields required to reassess the
specific check were not collected; reading an unrelated field does not resolve them.

ESC5, ESC6, ESC7, ESC8 and ESC11 are rated per actor from the same snapshot. ESC5
rates the connected account's control of the PKI directory object; ESC6 whether that
account can enroll on a CA that honours requester-supplied SANs; ESC7 its CA management
rights; and ESC8/ESC11 whether a relay victim can enroll in an authentication template
the affected CA issues. `exploitable` means the path is reachable for the connected actor,
or, for the relay checks, for a supported victim; a known block is `not_exploitable`;
incomplete directory, token or CA evidence stays `unknown`.

ESC9 and ESC16 are reported as configuration findings but are not rated against the
actor: both stay `unknown`. Whether the absent requester-SID extension actually yields
impersonation depends on the domain controller's `StrongCertificateBindingEnforcement`,
which the scan does not read because it normally needs administrative rights. See
[SID in a SAN URI](sid-san-uri.md).
