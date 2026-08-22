# CE2T

CE2T is an Active Directory Certificate Services enumeration and ESC assessment
framework for authorized security testing.

The current implementation includes the Stage 3 enumeration and analysis
foundation: secure LDAP connection handling, normalized domain/CA/template/ACL/
principal/endpoint models, principal and group resolution, reusable ACL analysis,
configuration checks separated from current-actor exploitability, SQLite workspace
migrations and snapshot round-tripping, ESC1 analysis, and a minimal interactive
shell.

Endpoint collection currently normalizes CES metadata published in Active Directory.
Reachability, NTLM, Extended Protection for Authentication, and RPC packet-privacy
state remain explicitly unknown until active endpoint transports are implemented;
CE2T does not infer relay exposure from missing evidence.

## Development

```console
python -m pip install -e '.[dev]'
pytest
python -m ce2t
```

The minimal shell workflow is:

```text
workspace new lab
set TARGET <dc-ip>
set SERVER_NAME <dc-fqdn>
set DOMAIN <domain-fqdn>
set USERNAME <user-upn-or-samaccountname>
set USE_LDAPS true
set CA_FILE <trusted-ca-pem>
connect
use scan/all
run
findings
show finding <id>
```

`connect` reads the password or LM:NT hash through a hidden prompt. Secret values
cannot be supplied through `set` and are never written to the workspace. TLS
certificate validation is enabled by default; disabling it requires the explicit
`set TLS_VERIFY false` operator action and produces a warning. LDAPS is also enabled
by default. `set USE_LDAPS false` switches to unencrypted LDAP on port 389 and emits
a prominent warning because credentials and directory data may be exposed.

Use CE2T only against systems for which you have explicit authorization. The
current code path is read-only and does not expose LDAP modification operations.
