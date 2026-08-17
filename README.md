# CE2T

CE2T is an Active Directory Certificate Services enumeration and ESC assessment
framework for authorized security testing.

The current implementation is the Stage 2 ESC1 vertical slice: secure LDAP
connection handling, CA and certificate-template enumeration, normalized models,
ESC1 analysis, SQLite workspaces, and a minimal interactive shell.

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
set USERNAME <user-upn>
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
`set TLS_VERIFY false` operator action and produces a warning.

Use CE2T only against systems for which you have explicit authorization. The
Stage 2 code path is read-only and does not expose LDAP modification operations.
