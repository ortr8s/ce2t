# Architecture

CE2T is one Python package, `ce2t`, split into eleven sub-packages. Each has one job
and may import only the packages listed for it below. The rule is enforced by
`tests/unit/test_import_layers.py`, which fails on any import that is not in its
table.

## Packages

| Package | Job | May import |
| --- | --- | --- |
| `models` | Frozen dataclasses for everything collected and reported: templates, CAs, principals, security descriptors, findings | nothing |
| `config` | Process settings (workspace location, LDAP timeout and page size) | nothing |
| `codecs` | Encoding and decoding of protocol and file formats: certificates and PFX, PKCS#7, PKINIT, Kerberos, PAC, CA policy and security blobs | `models` |
| `transport` | Everything that talks to the network: LDAP, CA RPC/DCOM, enrollment, PKINIT, HTTP probing, NTLM relay | `models`, `codecs` |
| `workspace` | SQLite persistence of snapshots, findings and the modification journal | `models`, `codecs` |
| `enumeration` | Turns directory entries and CA reads into a `CollectionSnapshot` | `models`, `codecs`, `transport` |
| `analysis` | ESC checks and per-actor exploitability, computed from a snapshot | `models`, `codecs` |
| `application` | Services: one per module, plus what they share | all of the above except `config` |
| `modules` | Shell-facing modules: a name, options and a call into a service | `models`, `application` |
| `output` | Console rendering | `models`, `modules` |
| `shell` | Prompt, commands, completion and the session context | `models`, `config`, `transport`, `workspace`, `application`, `modules`, `output` |

`ce2t.exceptions` sits outside the packages and is open to all of them.

The direction is `shell` → `modules` → `application` → the rest. Two consequences are
worth knowing:

- `analysis` cannot reach `transport`, `enumeration` or `workspace`. A check sees a
  snapshot and returns findings; it cannot open a connection or write to disk. This
  is what makes stored snapshots re-analysable offline.
- `application` cannot import `modules`. A service receives a `ModuleRunContext` and
  returns a `ModuleResult`, both defined in `application/contract.py`, and knows
  nothing about how the shell declared its options.

## Layout

```
src/ce2t/
  models/  config/  codecs/  workspace/  output/
  transport/
    auth.py  ccache.py  interfaces.py  rpc_worker.py   credentials and shared transport helpers
    ldap.py  ldap_write.py                    in-process LDAP (ldap3)
    http_endpoint.py                          NTLM / EPA probe of enrollment endpoints
    cert_auth.py  pkinit_worker.py            PKINIT and Schannel authentication
    ca/                                       CA policy and security (MS-CSRA, registry)
    enrollment/                               request, retrieve, resubmit (MS-ICPR, MS-WCCE, MS-CSRA)
    relay/                                    NTLM relay, SMB listener, coercion
  enumeration/
  analysis/
    checks/                                   one file per ESC: the configuration weakness
    exploitability/                           one file per ESC: can the connected actor use it
  application/
    contract.py                               ModuleRunContext, ModuleResult, Artifact
    cert/  exploit/  scan/  user/             services, grouped like the module names
  modules/
    base.py  registry.py
    cert/  exploit/  scan/  user/             `exploit/esc4` is modules/exploit/esc4.py
  shell/
```

## How a scan runs

`connect` resolves DC settings, binds using password, NTLM hash or a Kerberos
ccache, and selects one published CA. `SessionManager` owns the directory
connection, resolved settings, authenticated identity and reusable credentials.
An explicit conflicting `USERNAME` or `DOMAIN` requires reconnecting; unset options
use the session identity. Module contexts receive the authenticated username,
including when Kerberos supplied it from a ticket.

1. `run` in the shell asks the session context (`shell/session_context.py`) for a
   `ModuleRunContext`: the LDAP session, a copy of the credentials, the workspace
   and the option values.
2. `modules/scan/all.py` passes it to `ScanService` (`application/scan/all.py`).
3. `DataCollector` reads the domain, CAs, templates, PKI objects, principals and
   published enrollment endpoints over LDAP.
4. `CAAssessmentCollector` adds what LDAP does not hold: the selected CA's service
   permissions and issuance policy, and the state of its HTTP enrollment endpoints.
5. `ESCAnalyzer` runs every registered check over the snapshot, then
   `ExploitabilityEvaluator` rates each finding for the connected account.
6. The snapshot and findings are saved to the workspace in one call.

The scan performs no certificate enrollment or directory/CA-policy writes. Its
Remote Registry fallback can temporarily start or enable the service, then attempt
to restore its original state. See [CA collection](esc3-verification.md).

## How a modifying module runs

The services that journal directory or CA changes (`exploit/esc4`, `exploit/esc5`,
`exploit/esc7`, `user/modify`) use a dry-run plan and record recovery data before
writing. Their permission checks and cleanup differ:

1. Build the plan. With `DRY_RUN true` (the default) the plan is returned and
   no selected write is performed; building the plan can read live state.
2. ESC4/ESC5 refresh the actor and directory rights; ESC7 checks live CA permissions.
   `user/modify` resolves the user and relies on LDAP to enforce the write permission.
3. Write a journal record to the workspace before the change.
4. Make the change. With `AUTO true`, `exploit/esc4` and `exploit/esc5` then
   request the certificate and restore in the same run; otherwise the record stays
   open. ESC5 requests and deletes automatically only when the selected CA publishes
   the new template name. ESC7 grants/publication and user UPN changes remain in place
   until an explicit rollback.

`exploit/rollback` restores whatever the journal still lists as open, including
records left by an interrupted run.

`cert/auth` runs without an assessment session: PKINIT writes a ccache artifact and
Schannel opens a separate LDAP shell. Neither replaces the main session. Schannel
shell writes are not part of the workspace rollback journal.

## Rules the code keeps

- **Configuration and exploitability are separate.** A check reports the weakness;
  the evaluator reports `exploitable`, `not_exploitable` or `unknown` for one named
  actor. Missing or unreadable evidence is `unknown`.
- **RPC, DCOM and HTTP calls run in worker subprocesses.** The parent starts
  `python -m ce2t.transport.<worker>`, sends the request and the secret on stdin, and
  enforces a timeout. Frozen builds re-execute the binary with the same `-m`
  dispatch. LDAP is the exception and runs in-process.
- **Connection secrets stay in memory.** They are prompted for at `connect`, never
  accepted through `set`, and never written to the workspace database. Explicit
  certificate/key/ticket outputs are separate artifacts.
- **Base64 ccache input stays in memory.** `transport/ccache.py` validates it with
  Impacket. LDAP imports it into a unique native MIT `MEMORY` cache for the bind,
  destroying that cache on success, failure or interruption. RPC workers receive
  inline data on stdin and pass TGT/TGS objects to Impacket. No temporary ccache
  file is created. Existing file/loot input continues to use the selected file.
- **Module input and output passwords have separate lifetimes.** PFX input
  passwords are hidden, in-memory module options. `ENCRYPT_PFX` obtains a fresh
  output password at each `run`; it is not stored as an option or in history.
- **Module output files are private.** Certificates, keys and tickets are created
  with `O_EXCL` and mode `0600`; an existing path is refused.
  The workspace registers paths and metadata, not private-key or ticket bytes.
  The mode is a POSIX guarantee. On Windows it only sets the read-only attribute
  and access follows the DACL inherited from the parent directory, which CE2T
  leaves alone rather than shelling out to `icacls`; privacy there is the
  operator's choice of output directory.
## Adding things

**A check.** Add `analysis/checks/escN.py` with a `BaseCheck` subclass and register
it in `CheckRegistry` (`analysis/esc_analyzer.py`). To rate it per actor, add
`analysis/exploitability/escN.py` and map it in `_ASSESSORS`
(`analysis/exploitability/evaluator.py`).

**A module.** Add the service under `application/<family>/`, the module class with
its options under `modules/<family>/`, and register it in `modules/registry.py`.

## Known exceptions

- `application/ldap_shell.py` calls `ldap3` directly instead of going through
  `transport`.
- `transport/http_endpoint.py` and `transport/relay/ntlm_relay.py` each hold both the
  parent-side class and the worker entry point; the other workers have their own
  `*_worker.py` file.
