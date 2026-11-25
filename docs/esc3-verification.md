# ESC3 configuration verification

Connect as the account whose exposure you want to assess, then use the normal scan:

```text
use scan/all
run
```

`connect` selects the only published CA or asks for one when several are present;
`CA_HOST_NAME` can select it explicitly. `run` collects that CA and reads its policy with the
connected account's credentials. No second password prompt, separate
command, or represented-user setting is needed. It evaluates the connected actor's
source/target template enrollment, shared CA permissions, enrollment-agent scope,
and issuance policy. Permissive configuration is reported automatically; known
blocks are reported with reasons.

The represented subjects are read out of the CA's `EnrollmentAgentRights` ACL rather
than supplied by the operator: each entry names the agents it covers and the subject
SIDs they may act for, so the assessment reports which subjects the connected actor
may represent on the target template. Restrictions that are disabled or absent leave
that scope unbounded, which is reported as any subject. A deny is applied to the subjects it reaches without naming them: one on `Everyone`
or `Authenticated Users` blocks every later allow, and one on any other SID, which may be
a group, leaves a later allow `unknown`, because the represented subject's membership is
not read. The scope also stays `unknown` for an entry carrying no subject SIDs, or an
agent SID whose membership `tokenGroups` cannot decide. A permitted path names
the subjects it was established for; it still describes configuration, not successful
impersonation of any account.

When DNS cannot resolve the CA, optionally set both address overrides:

```text
set CA_HOST_NAME CA01.example.com
set CA_IP 192.168.30.101
run
```

The override only applies to CAs whose collected DNS name matches `CA_HOST_NAME`.
Collection reads `GetCASecurity`, `GetOfficerRights`, and `GetConfigEntry` through
MS-CSRA/DCOM with RPC packet privacy. If that attempt fails, times out, or returns
incomplete evidence, the same account is used for a Remote Registry (RRP) fallback
over SMB. Each transport attempt runs in its own isolated process with a 30-second
deadline. DCOM plus ordinary RRP fallback takes up to 60 seconds per CA; temporary
service activation, an RRP retry, and restoration can add three further bounded
stages (up to 150 seconds total). Progress messages identify each stage. DCOM
requires TCP 135 and dynamic RPC ports; RRP uses TCP 445 and the `winreg` named pipe.

Transport responsibilities in `transport/ca/` are split between `csra_worker.py`
(MS-CSRA/DCOM reads), `rrp_worker.py` (registry reads and connection retries), and
`rrp_recovery_worker.py` (the named-pipe trigger and SCM start/enable/restore
operations). `policy.py` coordinates collection and fallback. The pipe trigger uses the existing SMB
session; SCM activation and restoration retain their isolated worker processes.

RRP opens keys for querying only and reads the CA's `Security`,
`EnrollmentAgentRights`, active policy module, and `RequestDisposition` values.
CA registry values are never modified. For a missing/unavailable `winreg` pipe,
CE2T first attempts Impacket reg.py's named-pipe trigger using the existing SMB
session, waits one second, then retries once within the RRP worker's deadline.
This allows Windows to start a trigger-enabled RemoteRegistry service without
SCM permissions; Windows manages that service's lifetime.
If the pipe remains unavailable, CE2T attempts to recover the `RemoteRegistry`
service using SCM over `svcctl`, with the same connected account.
If stopped, it is temporarily started. If disabled,
its startup type is temporarily changed to Manual before starting. An already
running service is left unchanged. Authentication failures and access-denied
errors do not trigger service changes.

SCM recovery requires query, start and stop rights on `RemoteRegistry`, plus
change-configuration rights if the service is disabled. These permissions are
checked before changing the service; no alternate account or privilege bypass is
used. A local, secret-free journal records the original state and rollback intent
before each change. After the read, a separate worker attempts to restore the
original stopped state and startup type, including when activation or collection
times out or is interrupted. Restoration failures are reported with the original
state for manual recovery; process/host termination can prevent cleanup. Service
actions and errors persist with the collected CA policy evidence.

When the correct CA registry key opens successfully and querying the
`EnrollmentAgentRights` value returns `ERROR_FILE_NOT_FOUND`, enrollment-agent
restrictions are recorded as not configured. This satisfies only the restriction
check; template permissions, CA service enrollment rights and issuance policy must
still permit the path. The observation, transport and numeric status are stored
with the evidence and survive offline reanalysis.

Access denied, missing parent keys, transport failures, zero-byte values and
malformed descriptors remain unknown. A valid NULL DACL permits access; a valid
empty DACL blocks it. A known DCOM restriction policy takes precedence over RRP,
and its state and descriptor are kept together. Older snapshots without explicit
absence evidence retain their previous unknown status until recollected.

Successful DCOM fields are retained; RRP fills missing fields without mixing
request-disposition data from different policy modules. Per-field transport sources
and collection errors are stored in SQLite with the policy evidence. Original
DCOM failures remain visible even when fallback recovers usable data, as
`collection_errors` in the CA policy assessment evidence; they join the verdict's reason
only when evidence is still missing. Evaluation uses the available evidence for each
requirement. Unsupported or unreadable evidence
stays unknown.

LDAP and CA RPC always use the same connected account. If that account cannot
read CA policy, the scan retains unknown evidence. To assess with another account,
restart the tool and connect as that account, or change `USERNAME` and run `connect`
again. Changing the configured identity without reconnecting blocks the scan.
Credentials are passed to the isolated RPC worker over stdin and never stored in
SQLite or command arguments.

`AUTH_METHOD kerberos` uses the ccache identity for both LDAP and RPC. `USERNAME`
can remain unset, or match the cache's client name or full principal; the scan
receives the session's resolved account. A base64 ccache stays in memory, while a
path or ccache loot number uses the existing file. Both LDAP and RPC use Impacket
and the resolved DC address as the KDC on Linux, macOS and Windows; no native
GSSAPI installation or `krb5.conf` is needed. HTTP endpoint probing skips
authenticated HTTPS EPA checks under Kerberos,
so that part of the evidence may remain unknown.

Results are scoped to the connected actor, source/target templates, shared
issuing CA, and the represented subjects the CA policy names:

- `exploitable`: the checked configuration permits this ESC3 path.
- `not_exploitable`: a checked requirement blocks this specific path, with a reason.
- `unknown`: required evidence is unreadable, incomplete, malformed, or unsupported.

One permitting shared CA is sufficient; a blocked CA does not hide another unknown
or permitting path. Access denied is never interpreted as restrictions disabled.
Multiple required signatures, custom policy modules, unsupported ACEs/generic CA
rights, and unresolved CA-local group membership remain unknown. Required subject
email/UPN/DNS/CN attributes belong to one concrete account rather than to the
configuration, so they are checked when `cert/request` names that account in
`ON_BEHALF_OF`; a gap is reported there as a warning, not as a scan verdict.
Missing evidence is not proof that the
whole CA or domain is safe.

This is configuration verification, **not exploitation**: it does not issue
certificates, modify templates or CA policy, verify a certificate chain/NTAuth
trust, or test KDC/Schannel authentication. Certificate issuance, additional
template requirements, and final identity mapping remain separate prerequisites.
CA policy and target evidence survive workspace reloads and offline reanalysis.

Protocol references: Microsoft's [CA permissions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/509360cf-9797-491e-9dd1-795f63cb1538),
[agent restriction encoding](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/978e78f7-92ba-4295-b12e-e7e8c253731e),
and [officer/agent envelope](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/b497b1e1-a84c-40c8-9379-524193176fad).
