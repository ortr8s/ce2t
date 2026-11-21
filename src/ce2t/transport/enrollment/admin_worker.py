from __future__ import annotations

import json
import logging
import sys
from contextlib import suppress
from typing import Any

from impacket.dcerpc.v5.dcomrt import DCOMANSWER, DCOMCALL, DCOMConnection, IRemUnknown
from impacket.dcerpc.v5.dtypes import DWORD, LPWSTR, ULONG
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, DCERPCException
from impacket.uuid import uuidtup_to_bin

from ce2t.transport.ca.csra_worker import ADMIN_CLASS
from ce2t.transport.rpc_worker import (
    account,
    error_text,
    kerberos_tickets,
    split_secret,
    use_kerberos,
)

DCERPCSessionError = DCERPCException  # Impacket response decoder uses this module symbol.
# ICertAdminD, distinct from the ICertAdminD2 interface used by policy collection.
ADMIN_INTERFACE = uuidtup_to_bin(("d99e6e71-fc88-11d0-b498-00a0c90312f3", "0.0"))


class ResubmitRequest(DCOMCALL):  # type: ignore[misc]
    # MS-CSRA 3.1.4.1.3.
    opnum = 5
    structure = (("pwszAuthority", LPWSTR), ("dwRequestId", DWORD))


class ResubmitRequestResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("pdwDisposition", DWORD), ("ErrorCode", ULONG))


def resubmit(payload: dict[str, Any]) -> dict[str, Any]:
    connection = None
    try:
        request_id = payload["request_id"]
        if type(request_id) is not int or not 1 <= request_id <= 0xFFFFFFFF:
            raise ValueError("Invalid request id")
        username, domain = account(payload)
        password, lmhash, nthash = split_secret(payload)
        connection = DCOMConnection(
            (payload.get("remote_name") or payload["address"])
            if payload["method"] == "kerberos" else payload["address"],
            username=username,
            password=password,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
            oxidResolver=False,
            authLevel=RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            remoteHost=payload["address"],
            doKerberos=use_kerberos(payload),
            kdcHost=payload.get("kdc_host") or None,
            **kerberos_tickets(payload),
        )
        remote = connection.CoCreateInstanceEx(ADMIN_CLASS, ADMIN_INTERFACE)
        remote.get_cinstance().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        interface = IRemUnknown(remote)
        call = ResubmitRequest()
        call["pwszAuthority"] = payload["ca_name"] + "\0"
        call["dwRequestId"] = request_id
        call["ORPCthis"] = interface.get_cinstance().get_ORPCthis()
        call["ORPCthis"]["flags"] = 0
        interface.connect(ADMIN_INTERFACE)
        response = interface.get_dce_rpc().request(call, interface.get_iPid())
        if int(response["ErrorCode"]):
            raise DCERPCException(error_code=int(response["ErrorCode"]))
        return {"disposition": int(response["pdwDisposition"]), "errors": []}
    except Exception as exc:
        return {"disposition": None, "errors": [error_text("ResubmitRequest", exc)]}
    finally:
        if connection is not None:
            with suppress(Exception):
                connection.disconnect()


def main() -> None:
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(resubmit(json.load(sys.stdin))))
    except Exception:
        print(json.dumps({"disposition": None, "errors": ["ResubmitRequest worker failed"]}))


if __name__ == "__main__":
    main()
