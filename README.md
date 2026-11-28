# CE2T

CE2T is an Active Directory Certificate Services enumeration and ESC assessment
framework for authorized security testing.

It runs as an interactive shell. `connect` opens one authenticated LDAP session,
`scan/all` collects the AD CS configuration and evaluates it, and the findings are
stored in a SQLite workspace. Every finding keeps two things apart: the
configuration weakness, and whether the connected account can use it
(`exploitable`, `not_exploitable` or `unknown`). Missing evidence stays `unknown`;
it is never reported as safe. Separate modules request certificates, authenticate
with them, and carry out selected ESC paths.

## Install and build

Python 3.11 or newer is required. Install into a virtual environment:

```console
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m ce2t
```

On Windows, activate with `.venv\Scripts\Activate.ps1`. The installed `ce2t`
command also starts the shell.

`./build.sh` uses `.venv`, installs the build dependencies, and runs PyInstaller.
On Linux it builds `dist/ce2t` and, with staticx, `dist/ce2t-static`, which bundles its
runtime libraries. It first checks for `objdump`, `objcopy` and `patchelf`; on Debian or
Ubuntu install them with `sudo apt install binutils patchelf`. On macOS it builds a native
`dist/ce2t`, without staticx. On Windows, `./build.ps1` builds `dist/ce2t.exe`. Both
scripts use `ce2t.spec`. Build each executable on its target operating system. To start without the ASCII art
banner, set `show_banner` to `False` in `src/ce2t/config/settings.py` before building.

Development checks are `pytest`, `ruff check src tests`, and `mypy`.

## First scan

The minimal shell workflow is:

```text
workspace new lab
set DC_IP <dc-ip>
set DC_HOST_NAME <dc-fqdn>
set DOMAIN <domain-fqdn>
set USERNAME <user-upn-or-samaccountname>
set USE_LDAPS true
set TLS_CA_CERT <trusted-ca-pem>
connect
use scan/all
run
findings
show finding <id>
```

Replace the placeholders before running these commands. `TLS_CA_CERT` is optional
if the DC certificate is already trusted by the system store. `DOMAIN` can be
discovered from RootDSE, and `DC_IP` can be resolved from `DC_HOST_NAME`.

Each scan assesses one CA. At `connect`, CE2T uses `CA_HOST_NAME` if supplied,
otherwise selects the only published CA or asks you to choose one. `CA_HOST_NAME`
is a DNS host name; the module option `CA` is the CA's common name. Set `CA_IP`
alongside the matching `CA_HOST_NAME` when that host does not resolve. Re-run
`scan/all` after changing the assessed CA; findings and module CA lookup use the
workspace's latest scan.

## Shell options

Use `unset <OPTION>` to clear an optional value or restore its default, for example
`unset CA_IP`. Clear the other CA address override with `unset CA_HOST_NAME`. `unset USE_LDAPS` and `unset TLS_VERIFY` restore `true`;
`unset AUTH_METHOD` restores `password`. Module options revert to their declared
defaults. LDAP connection/authentication changes take effect on the next `connect`;
CA overrides take effect on the next `run`.
An explicit `USERNAME` or `DOMAIN` that differs from the authenticated identity
blocks session-based modules until you reconnect. An unset value uses the session's
resolved identity. Leaving a module with `back` keeps the connection; selecting a
module with `use` clears the previous module's options.

Several options can be set in one command as `KEY=VALUE` pairs, for example
`set USE_LDAPS=false TLS_VERIFY=false`. A refused pair leaves every option unchanged.
`export options` prints the current settings as such a command, ready to paste back:
without a module selected it exports the connection options, and with one selected it
exports that module's options alone. Secrets are named but never exported, and values
a bound finding derived are left to `FINDING_ID` to derive again.

Quote values containing spaces in `KEY=VALUE` form, for example
`set APPLICATION_POLICIES="Client Authentication"`. Shell commands do not support
trailing `#` comments: paste command lines alone. `help`, `show modules` and
`show options` list the commands, modules and current option defaults.

## Certificate files and passwords

Modules that create PFX files use `ENCRYPT_PFX`, which defaults to `false`.
Use `set ENCRYPT_PFX true` to encrypt the output. When you issue `run`, the shell
asks for a non-empty password through a hidden prompt before running the module.
The password applies only to that run and is not stored in module options or
command history. `set ENCRYPT_PFX false` or `unset ENCRYPT_PFX` restores unencrypted
output. To open an existing encrypted PFX, `cert/auth` still uses
`set PFX_PASSWORD` with its hidden prompt; enrollment-agent input uses
`set AGENT_PFX_PASSWORD`.

These input passwords remain in the selected module's in-memory options until
unset or the module is left. They are redacted in option listings and excluded
from history and option exports. `ENCRYPT_PFX` protects the output PFX; it does
not encrypt saved request keys or ccache files.

PFX, KEY and ccache artifacts are registered by path and identity in `show loot`.
Use a loot number wherever `PFX`, `AGENT_PFX` or `KEY` accepts that artifact kind.
Output defaults to an account-based name in the active workspace, with a numeric
suffix when necessary. An explicit existing `OUTPUT` is refused. On POSIX,
artifact files are created with mode `0600`.

On Windows that mode only sets the read-only attribute. Access is decided by the
DACL a file inherits from its parent directory when it is created, and CE2T does
not alter it. Under a path such as `C:\tools\ce2t` the inherited DACL grants the
local `Users` group read, so PFX, KEY and ccache files are readable by every
local account on that host. Keep the working directory and any explicit `OUTPUT`
under your own profile, such as `%LOCALAPPDATA%` or `%USERPROFILE%`, whose DACL
already excludes other non-administrator accounts; or restrict the directory
once yourself, for example
`icacls C:\ce2t /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`, and let new
files inherit it. A local administrator or SYSTEM reads these files either way.
`ENCRYPT_PFX` is the only protection here that does not rely on filesystem
permissions, and it covers the output PFX only, not request keys or ccache files.

## Connection authentication

`AUTH_METHOD` defaults to `password`. Use `set AUTH_METHOD ntlm_hash` for an
NTLM hash, or `set AUTH_METHOD kerberos` for a credential cache.

`connect` reads the password or hash (`NT`, `:NT` or `LM:NT`) through a hidden prompt,
after the connection settings have been checked. With `set AUTH_METHOD kerberos` it
instead reads a Kerberos credential cache: a ccache file path, a `show loot` number, or a
base64-encoded ccache (the output of `cat ticket.ccache | base64`). The ticket supplies the
identity, so `USERNAME` is optional; when set, it must match the cache, as must `DOMAIN`.
`DC_HOST_NAME` is required for the `ldap` service principal. Base64 caches stay in memory:
LDAP and RPC parse tickets directly with Impacket, without temporary files.
The same authentication implementation is used on Linux, macOS and Windows; it does
not require python-gssapi, MIT Kerberos, a system ticket cache or `krb5.conf`.
`DC_IP` selects the KDC for both LDAP and RPC. An exact cached LDAP service ticket
can be used without contacting the KDC; otherwise a TGT is needed to request one.
LDAP authenticates through Kerberos-only SPNEGO, verifies the server's Kerberos
reply and supplies TLS channel binding when LDAPS is enabled. It does not negotiate
SASL signing/sealing on plain LDAP; use LDAPS if the DC requires LDAP signing.
Connection secrets cannot be supplied through `set` and are never written to the
workspace database. Credentials are retained in memory for the connected session
so CA RPC reads need no second login. They are cleared when the session closes or
reconnects; temporary copies are cleared after each module run.

TLS certificate validation is enabled by default; disabling it requires the explicit
`set TLS_VERIFY false` operator action and produces a warning. While it is enabled,
LDAPS requires `DC_HOST_NAME`: the certificate is checked against the name you set,
never one read from the DC itself. LDAPS is also enabled by default.
`set USE_LDAPS false` switches to unencrypted LDAP on port 389 and emits
a prominent warning because credentials and directory data may be exposed.

For an existing ccache, use the same connection settings as above, then:

```text
set AUTH_METHOD kerberos
unset USERNAME
connect
use scan/all
run
```

At the hidden prompt, enter a ccache path, its loot number, or the base64 text
itself. Base64 whitespace is ignored; paste multiline data as one line for the
line-based prompt. A PFX loot entry is not a ccache. `USERNAME` may remain unset
through the scan, or match the cache's client name or full principal. Changing
authentication mode affects the next `connect`; a new bind attempt closes the
previous session, even if that attempt fails.

For Kerberos failures, check that `DC_HOST_NAME` names the DC's LDAP service and
`DC_IP` reaches its KDC (TCP port 88). Clock skew requires synchronized clocks;
an expired ticket needs replacement. `KRB5_CONFIG` does not affect CE2T's ticket
exchange. Changing `TLS_VERIFY` only affects TLS certificate validation.

With Kerberos, CA RPC uses the same ticket identity. The HTTP probe still checks
for NTLM advertisement, but skips authenticated HTTPS EPA probes that require a
password or NT hash; unavailable EPA evidence remains unknown.

## Workspaces and collected data

CE2T opens `workspaces/default` relative to its working directory. The workspace
directory is created with mode `0700` and its database with `0600`; on Windows
these modes have no effect, for the reason given under Certificate files and
passwords, so a workspace under a path other local accounts can read exposes the
collected directory data and findings to them. `workspace new` and
`workspace load` open a named workspace; `workspace list` lists them, and
`show workspaces` lists them one per line with the open one marked `(current)`. Workspaces
hold SQLite snapshots, findings, artifact references and rollback journals.
Switching workspaces keeps the live connection but clears finding-derived options.
Before scanning a different domain into an existing workspace, `run` asks for
confirmation. Use separate workspaces when you want to retain separate active
assessment histories.

| Command | Result |
| --- | --- |
| `findings` / `show findings` | Active findings in the workspace |
| `show finding <id>` | Evidence and actor-specific status for one active finding |
| `show data` / `show data all` | Browse the latest collected snapshot |
| `show data ca` | Browse the collected CA data |
| `show data template <name>` | Browse one template's collected attributes |
| `show data export [directory]` | Write a timestamped text report to an existing directory; defaults to the workspace |
| `show loot` | Registered PFX, KEY and ccache paths, with their artifact kinds |
| `show rollbacks` | Unrestored directory and CA changes |
| `show workspaces` | Workspaces, with the open one marked `(current)` |

`FINDING_ID` accepts an active finding supported by the selected module. Explicit
options override values derived from a finding; `unset` restores the derived
value. A rescan can supersede finding IDs, so select the current ID before running
a bound module again. `exit` closes the session and workspace.

## Operation scope

Use CE2T only against systems for which you have explicit authorization. `scan/all`
never modifies the directory. Certificate requests (`cert/request`), certificate
authentication (`cert/auth`), template modification (`exploit/esc4`), template
creation (`exploit/esc5`), the CA certificate-manager grant (`exploit/esc7`), the NTLM
relay to web enrollment (`exploit/esc8`) or to RPC enrollment (`exploit/esc11`), and request
resubmission (`cert/resubmit`) are separate modules. Template modification, creation,
user UPN changes, CA grants/publication, relay, rollback and request resubmission
require an explicit `set DRY_RUN false`.
`cert/request` submits its certificate request immediately.
When RRP is unavailable because its service is stopped or disabled, collection
can temporarily start Remote Registry and attempts to restore its previous state afterward.

## Checks

`scan/all` runs every check below.

| ESC | Finding |
| --- | --- |
| ESC1 | Enrollee-supplied subject with authentication capability |
| ESC2 | Broad-purpose certificate template |
| ESC3 | Misconfigured certificate request agent chain |
| ESC4 | Low-privileged control of certificate templates |
| ESC5 | Low-privileged control of PKI directory objects |
| ESC6 | CA honours requester-supplied subject alternative names |
| ESC7 | Low-privileged CA management rights |
| ESC8 | NTLM relay to HTTP enrollment endpoints |
| ESC9 | Authentication template omits the requester SID security extension |
| ESC11 | NTLM relay to RPC certificate enrollment (MS-ICPR) |
| ESC13 | Issuance policy linked to a group on an enrollable authentication template |
| ESC15 | Schema version 1 template accepts requester-supplied application policies |
| ESC16 | CA omits the requester SID security extension from every certificate |
| ESC17 | Enrollee-supplied subject with server authentication capability |

How the statuses are decided is described in
[assessment semantics](docs/assessment-semantics.md) and
[ESC3 configuration verification](docs/esc3-verification.md), which also covers how
CA policy is collected.

## Modules

| Module | What it does | `DRY_RUN` by default |
| --- | --- | --- |
| `scan/all` | Assess the selected CA and run all implemented ESC checks; Remote Registry recovery may temporarily change service state | n/a |
| `cert/request` | Request a certificate from an enterprise CA over MS-ICPR or MS-WCCE | no |
| `cert/retrieve` | Fetch a pending or approved request by id and package it with the saved key | no |
| `cert/resubmit` | Resubmit a pending or denied CA request over MS-CSRA | yes |
| `cert/auth` | Authenticate with a certificate: PKINIT for a TGT, or Schannel for an LDAP shell | no |
| `user/modify` | Change only a selected user's UPN and record its previous value for rollback | yes |
| `exploit/esc4` | Weaken a controlled template to ESC1 issuance settings, then restore it | yes |
| `exploit/esc5` | Create a certificate template object, request from it, then delete it | yes |
| `exploit/esc7` | Grant ManageCertificates or publish a template on a CA | yes |
| `exploit/esc8` | Relay a coerced NTLM authentication to AD CS web enrollment | yes |
| `exploit/esc11` | Relay a coerced NTLM authentication to AD CS RPC enrollment (MS-ICPR) | yes |
| `exploit/rollback` | Restore the directory and CA modifications listed by `show rollbacks` | yes |

All modules except `cert/auth` require `connect` in the interactive shell,
including relay modules with `COERCE listen`. CA-dependent modules resolve `CA`
against the workspace scan. `user/modify` and journal rollback do not require a
prior scan. A dry run can read live permissions and validate options; it does not
perform the selected write or start a relay listener.

## Requesting and authenticating with certificates

After `connect` and a scan that collected the CA, a normal request is:

```text
use cert/request
set CA EXAMPLE-CA
set TEMPLATE User
run
show loot
```

`cert/request` has no `DRY_RUN`: `run` submits the request. `PROTOCOL icpr`
(default) uses RPC over SMB; `PROTOCOL wcce` uses DCOM. Pending or denied requests
retain an unencrypted PEM key beside the planned PFX as `<output>.key.pem`,
registered as KEY loot. After issuance, use `cert/retrieve` with `CA`, `REQUEST_ID`
and the matching `KEY` path or loot number. See [resubmission](docs/cert-resubmit.md)
when an authorized CA administrator needs to approve the request first.

`cert/auth` uses a PFX path or loot number independently of the assessment session.
Its default `METHOD schannel` opens a separate LDAP shell. `METHOD pkinit` requests
a TGT and saves a ccache artifact; it does not automatically run `connect`:

```text
use cert/auth
set PFX <pfx-path-or-loot-id>
set METHOD pkinit
run
show loot
back
set AUTH_METHOD kerberos
unset USERNAME
connect
```

Enter the newly created **ccache** loot number at the connection prompt.
`RECOVER_NT_HASH true` additionally requests hash recovery during PKINIT and prints
the result once; failure to recover it does not discard an obtained TGT.
PKINIT currently does not verify the KDC certificate or the reply's CMS signature.
Certificate issuance and successful authentication are separate results. See the
[certificate mapping and LDAP shell guide](docs/sid-san-uri.md) for the supported
certificate-authentication flows and their limits.

## Changing a user's UPN

After `connect`, select a user by sAMAccountName, current UPN or distinguished name.
`user/modify` reads the connected domain directly, so it does not require `scan/all`.
It changes only `userPrincipalName`, using the connected account's permissions.

```text
use user/modify
set USER=alice UPN=alice.renamed@example.test
run
set DRY_RUN=false
run
```

The first run shows the plan. The second writes the UPN and reads it back to verify
the change. Empty UPN values are rejected. The previous value (including an absent
attribute) is recorded before writing and can be restored with `exploit/rollback`.
Use `show rollbacks` to inspect pending changes; rollback restores all open changes
in the workspace. Restore an existing change before modifying the same user again.

## Documentation

- [Architecture](docs/architecture.md): packages, dependency rule, how a scan and a
  modifying module run.
- [Assessment semantics](docs/assessment-semantics.md)
- [ESC3 configuration verification and CA policy collection](docs/esc3-verification.md)
- [`cert/resubmit`](docs/cert-resubmit.md)
- [`exploit/esc4`](docs/exploit-esc4.md)
- [`exploit/esc5`](docs/exploit-esc5.md)
- [`exploit/esc7`](docs/exploit-esc7.md)
- [`exploit/esc8`](docs/exploit-esc8.md)
- [`exploit/esc11`](docs/exploit-esc11.md)
- [SID in a SAN URI (ESC9/ESC16) and the Schannel LDAP shell (ESC10)](docs/sid-san-uri.md)
- [Application policies in a request (ESC15)](docs/esc15-application-policies.md)
- [Restoring modifications](docs/rollback.md)
