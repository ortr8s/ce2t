# Resubmitting pending or denied certificate requests

`cert/resubmit` calls `ICertAdminD::ResubmitRequest` (MS-CSRA) for one request already
stored at the selected CA. First `connect` and run `scan/all` to collect that CA.
Select its common name from the workspace scan and use the request ID
reported by `cert/request`:

```text
use cert/resubmit
set CA TEST-CA
set REQUEST_ID 7
run
set DRY_RUN false
run
```

The first run shows the plan without contacting the CA. With `DRY_RUN false`, the module
makes one administrative call using the connected account over DCOM with RPC packet
privacy (TCP 135 and dynamic RPC ports). `CA_HOST_NAME` / `CA_IP` overrides apply just as
they do to certificate requests. `REQUEST_ID` must be between 1 and 4294967295.

The call requires **Manage Certificates** (Officer). For a **denied** request,
MS-CSRA additionally requires the caller to be a CA administrator (**Manage CA**).
Officer restrictions also apply. The CA evaluates the current permissions; a stored
ESC7 finding does not grant or replace them. This module does not grant itself rights,
publish templates or change CA policy.

The result reports the CA disposition and its numeric code. An issued result means the
CA confirmed issuance; it does not return a certificate or create a PFX. Retrieve it
with the key saved by the original request:

```text
use cert/retrieve
set CA TEST-CA
set REQUEST_ID 7
set KEY ./request.pfx.key.pem
set OUTPUT ./request.pfx
run
```

A `KEY` loot number can replace the key path. `cert/retrieve` defaults to
`PROTOCOL icpr`; select `wcce` when required. Without an explicit `OUTPUT`, a key
named `<output>.key.pem` restores the original planned output path. Existing output
files are refused, and a key that does not match the issued certificate is rejected.
The key is retained after retrieval. `ENCRYPT_PFX true` asks for the output PFX
password at `run`; it does not encrypt the saved PEM key.

A pending result remains pending; denial and other error codes are reported as errors.
On a timeout or lost response the CA may already have processed the request, so there is
no automatic retry. Check the CA's request state or try `cert/retrieve` before resubmitting
again. Issuance is persistent: `exploit/rollback` does not revoke certificates.

Protocol references: [ResubmitRequest](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/ffba57d3-f471-4d74-ad37-87114182df30)
and [CA permissions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/509360cf-9797-491e-9dd1-795f63cb1538).
