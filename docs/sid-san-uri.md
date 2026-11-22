# SID in a SAN URI (ESC9/ESC16 under strong mapping)

When a domain controller enforces strong certificate mapping (Full Enforcement,
`StrongCertificateBindingEnforcement = 2`), a UPN in the SAN maps only weakly and no
longer authenticates on its own. A certificate that also carries the target account's SID
in a SAN URI of the form `tag:microsoft.com,2022-09-14:sid:<SID>` is treated as a strong
mapping by the KDC — but only when the UPN maps weakly to that same account and no
`szOID_NTDS_CA_SECURITY_EXT` SID contradicts it (MS-PKCA 3.1.5.2.1.6). That absent
security extension is exactly what ESC9 (a template with `CT_FLAG_NO_SECURITY_EXTENSION`)
or ESC16 (a CA with the extension on its `DisableExtensionList`) provides.

`cert/request` takes a `SID` option that embeds this URI, and a `SAN` option that chooses
how the supplied names are delivered:

- `SAN csr` — the names go in the CSR's SAN extension. Use against an **ESC1** template
  (one that allows an enrollee-supplied subject).
- `SAN attribute` — the names go in the `san:` request attribute. Use against an **ESC6**
  CA (one with `EDITF_ATTRIBUTESUBJECTALTNAME2`), which builds the SAN from the attribute.
- `SAN both` (default) — sends the names both ways.

In a lab domain `example.lab`, impersonating `administrator` (whose SID you already read,
e.g. with the scan or `lookupsid`) from the low-privileged account `clerk`:

First `connect` and run `scan/all` to collect the CA and template. Here
`UserNoSecExt` must combine an authentication-capable ESC9 template (no SID
extension) with enrollee-supplied subject/SAN support for the `SAN csr` request.
Shell commands do not strip trailing comments, so paste command lines alone:

```text
use cert/request
set CA EXAMPLE-CA
set TEMPLATE UserNoSecExt
set UPN administrator@example.lab
set SID S-1-5-21-1151514997-1173878538-915083476-500
set SAN csr
set OUTPUT ./administrator.pfx
run
```

ESC1 vs ESC6 differ only in where the SAN travels: for an ESC6 CA, publish the same
request with `set SAN attribute` against a template you may enroll in, and the CA supplies
the SAN. Both require the SID extension to be absent (ESC9 template, or an ESC16 CA that
strips it from every certificate).

`cert/request` reports what the issued certificate actually carries — the UPN, the SAN URI
SID, and any `szOID_NTDS_CA_SECURITY_EXT` SID — and warns when the CA dropped the URI or
stamped a conflicting extension SID. A conflicting extension SID blocks the path: the KDC
checks it against the account the certificate maps to, and the SAN URI does not override
it. **Issuing the PFX does not prove the
impersonation works.** Confirm the mapping:

```text
use cert/auth
set PFX ./administrator.pfx
set METHOD pkinit
set OUTPUT ./administrator.ccache
run
```

PKINIT does not verify the KDC certificate or the reply's CMS signature. Reply format,
request nonce and Diffie-Hellman public value checks remain in place.

`PFX` also accepts a PFX loot number from `show loot`. If it is encrypted, enter
`set PFX_PASSWORD` without a value and provide the password at the hidden prompt.
`METHOD` defaults to `schannel`, so select `pkinit` explicitly for a ticket.
Without `OUTPUT`, a successful PKINIT run saves an account-named `.ccache` in the
workspace and registers it as ccache loot. Existing explicit output paths are refused.
`RECOVER_NT_HASH true` additionally attempts hash recovery and prints the hash once;
an obtained TGT is retained even if that step fails.

A PKINIT run does not replace the main assessment session. To use its result for
scanning:

```text
show loot
back
set AUTH_METHOD kerberos
unset USERNAME
connect
use scan/all
run
```

At the hidden prompt enter the **ccache** loot number, its file path, or a base64
ccache. Base64 input stays in memory; LDAP uses a native MEMORY cache and RPC
receives tickets directly. The username for scanning is taken from the ticket.
This is separate from PKINIT's explicit output file. See
[connection authentication](../README.md#connection-authentication) for KDC discovery,
TLS validation and runtime requirements. A KDC rejection is reported by error name;
CE2T does not automatically fall back from PKINIT to Schannel.

Expected result: under Full Enforcement with the extension absent and the SAN URI SID
matching the UPN's account, `cert/auth` obtains a ticket as that account. It fails when the
SID does not match the UPN's account, when the CA stamped its own SID into the security
extension (the extension SID then contradicts the account the UPN maps to), or when the CA
refused the supplied SAN (the template is not ESC1-capable and the CA is not
ESC6-capable). Use only against a domain you are authorized to test.

## Schannel LDAP shell (ESC10)

`cert/auth` works without `connect`, `USERNAME`, or an initial password/hash identity for
both Schannel and PKINIT. Set `DC_IP` or `DC_HOST_NAME` and `PFX`; unset DC metadata is
resolved using DNS/anonymous RootDSE as for `connect`. Set `DOMAIN` explicitly if discovery
is unavailable. PKINIT with `DC_IP` and `DOMAIN` does not require LDAP discovery. Schannel
always uses LDAPS and honors `TLS_VERIFY` and `CA_TLS_CERT`; while `TLS_VERIFY` is true it
requires `DC_HOST_NAME`, which is never taken from RootDSE. Authentication uses the current
connection options and does not change any existing assessment session or findings.

`set METHOD schannel` binds to LDAPS with the certificate as a client credential and, once
the domain controller maps it to an account, drops into an interactive LDAP shell that acts
**as that account**. This is the exploitation side of weak certificate mapping (ESC10): a
certificate forged for a victim — for example one carrying a supplied UPN — that the DC maps
over Schannel lets you run directory writes as the victim. Whether a given write lands is
decided by the DC against the mapped identity's rights.

```text
use cert/auth
set PFX ./victim.pfx
set METHOD schannel
run
ldap> add_pc LABPC01
ldap> set_rbcd DC01$ LABPC01$
ldap> exit
```

The shell is limited to the writes an ESC10 takeover needs:

| Command | Writes |
| --- | --- |
| `add_pc <computer-name> [container-dn]` | Creates a computer account with a random password, DNS hostname and HOST/RestrictedKrbHost SPNs |
| `del_pc <computer>` | Deletes a computer account |
| `set_upn <target> <upn>` | `userPrincipalName` |
| `set_spn <target> <spn>` | `servicePrincipalName` |
| `set_samaccountname <target> <name>` | `sAMAccountName` |
| `set_dns <target> <dnsHostName>` | `dNSHostName` |
| `set_rbcd <target> <attacker>` | `msDS-AllowedToActOnBehalfOfOtherIdentity` (lets `attacker` impersonate to `target`) |
| `clear_rbcd <target>` | removes the delegation |
| `change_password <target> <new-password>` | `unicodePwd` (LDAPS only) |
| `add_to_group` / `del_from_group <member> <group>` | the group's `member` |

A target is a `sAMAccountName` or a distinguished name; quote any value containing spaces.
`add_pc` accepts a 1-15 character computer name (letters, digits and internal hyphens),
with an optional trailing `$`. It uses the domain's default computers container, including
redirection to an OU, unless a container distinguished name follows the computer name (the
object becomes `CN=<name>,<container-dn>`). The generated password is displayed on success,
or alongside an explicitly unknown outcome if the LDAP add is interrupted; save it for later
use. Creation requires LDAPS/StartTLS and is subject to the mapped account's rights and
machine quota. Use the returned account name, e.g. `LABPC01$`, with `set_rbcd`. Creation is
not journalled; remove the test computer with `del_pc` when finished. `del_pc` takes the
computer's name (the trailing `$` is optional) or distinguished name, and refuses an object
that is not a computer, or that is a domain controller.
Text setters print the previous attribute values; `set_spn` replaces the complete SPN list.
For a journalled UPN change using the main connected session, use
[`user/modify`](../README.md#changing-a-users-upn). That module is separate from
the Schannel shell's `set_upn` command.
`set_rbcd` refuses to overwrite an existing descriptor, including one created concurrently.
`clear_rbcd` deletes only the descriptor it read and prints its previous bytes as hex;
it removes delegation, rather than restoring an older configuration. Password resets cannot
report the previous password. **These writes are not journalled** — the shell acts as the
mapped account, which is not the identity `exploit/rollback` replays as. Restore changes
manually using the previous values or the inverse group operation. If communication fails
during a write, its outcome is unknown: inspect the directory before retrying. Reading the mapped
identity does not require the shell to write anything: type `exit` to leave immediately. Use
only against a domain you are authorized to test.
