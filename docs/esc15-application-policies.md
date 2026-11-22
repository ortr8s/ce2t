# Application policies in a request (ESC15)

`cert/request` can name application policies in the request with `APPLICATION_POLICIES`.
A CA without the CVE-2024-49019 fix copies them into a certificate issued from a schema
version 1 template, where they stand beside the template's own extended key usages. That
is the condition an ESC15 finding reports, and its patch prerequisite stays unknown to the
scan. An issued certificate lets the module report which requested policies are present;
that comparison alone is not proof of the CA's patch level.

Run `connect` and `scan/all` first and use an active ESC15 finding:

```text
use cert/request
set FINDING_ID <esc15-finding-id>
set UPN administrator@lab.com
set OUTPUT ./esc15.pfx
run
```

The finding fills `CA`, `TEMPLATE` and `APPLICATION_POLICIES`. This module has no
`DRY_RUN`: `run` submits the request. `OUTPUT` is optional; a default name is chosen
in the workspace. `ENCRYPT_PFX true` prompts for an output password at each run,
and the resulting PFX appears in `show loot`.

## The option

`APPLICATION_POLICIES` takes a comma-separated list. Each entry is a dotted OID or the
display name Windows uses, in any letter case:

```text
set APPLICATION_POLICIES Client Authentication
set APPLICATION_POLICIES Certificate Request Agent, 1.3.6.1.5.5.7.3.2
```

An entry that is neither a known name nor an encodable OID is refused before the CA is
contacted, and the refusal lists the accepted names. A policy named twice is requested
once. The policies travel in the request's `1.3.6.1.4.1.311.21.10` extension, so they
are sent the same way over `icpr` and `wcce`, and inside an `ON_BEHALF_OF` request.

Binding an ESC15 finding presets `Client Authentication`, because without a policy the
request is an ordinary enrollment and tests nothing. A value you `set` takes precedence;
`set APPLICATION_POLICIES ""` clears it while the finding stays bound. Findings of other
kinds leave the option alone.

## What the run reports

After issuance the certificate is read back and each requested policy is accounted for:

- `The issued certificate carries the requested application policy ...` for those present.
- `[WARNING]: The CA issued the certificate without the requested application policy ...`
  for those absent. This reports that the requested policy is absent from this
  certificate, without attributing the result to a particular patch.
- A warning that the extension could not be read, when it is present but malformed.
  Nothing is claimed either way in that case.

The certificate is issued and the PFX kept in all three cases. The comparison is by OID
only: on a template whose own policies already include the requested one, it is present
whether or not the CA honoured the request.

## Using the certificate

- **Client Authentication**, with `UPN` (and `SID` where strong mapping is enforced) on a
  template that lets the requester supply the subject: authenticate with `cert/auth` and
  `METHOD schannel`. `METHOD pkinit` is not expected to accept it, because the KDC reads
  the extended key usages, which still hold the template's values.
- **Certificate Request Agent**: the certificate can act as an enrollment agent. Use it as
  `AGENT_PFX` with `ON_BEHALF_OF` in a second `cert/request`.

Issuance is persistent: the certificate stays valid until it is revoked at the CA.
