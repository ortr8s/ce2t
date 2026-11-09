"""Isolated MS-CSRA reads and guarded CA security writes; no write retries."""
from __future__ import annotations

import json
import logging
import sys
from contextlib import suppress
from typing import Any

from impacket.dcerpc.v5.dcomrt import DCOMConnection, IRemUnknown
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, DCERPCException

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.transport.ca_csra import (
    ADMIN_CLASS,
    ADMIN_INTERFACE,
    GetCASecurity,
    SetCASecurity,
    _blob,
)
from ce2t.transport.rpc_worker import account, error_text, split_secret


def security_operation(payload: dict[str, Any]) -> dict[str, Any]:
    connection = None
    try:
        operation = payload["operation"]
        if operation not in {"read", "write"}:
            raise ValueError("Invalid CA security operation")
        expected = target = b""
        if operation == "write":
            expected = bytes.fromhex(payload["expected"])
            target = bytes.fromhex(payload["security"])
            parse_policy_acl(expected)
            parse_policy_acl(target)
        username, domain = account(payload)
        password, lmhash, nthash = split_secret(payload)
        connection = DCOMConnection(
            payload["address"], username=username, password=password, domain=domain,
            lmhash=lmhash, nthash=nthash, oxidResolver=False,
            authLevel=RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
        )
        remote = connection.CoCreateInstanceEx(ADMIN_CLASS, ADMIN_INTERFACE)
        remote.get_cinstance().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        interface = IRemUnknown(remote)

        def request(call: Any) -> Any:
            call["pwszAuthority"] = payload["ca_name"] + "\0"
            call["ORPCthis"] = interface.get_cinstance().get_ORPCthis()
            call["ORPCthis"]["flags"] = 0
            interface.connect(ADMIN_INTERFACE)
            reply = interface.get_dce_rpc().request(call, interface.get_iPid())
            if int(reply["ErrorCode"]):
                raise DCERPCException(error_code=int(reply["ErrorCode"]))
            return reply

        def read() -> bytes:
            data = _blob(request(GetCASecurity())["pctbSD"])
            parse_policy_acl(data)
            return data

        current = read()
        if operation == "write":
            if current != expected:
                return {"security": None, "error": "CA security changed; write blocked"}
            call = SetCASecurity()
            call["pctbSD"]["cb"] = len(target)
            call["pctbSD"]["pb"] = target
            request(call)
            current = read()
            if current != target:
                return {"security": None, "error": "CA security read-back mismatch"}
        return {"security": current.hex(), "error": ""}
    except Exception as exc:
        return {"security": None, "error": error_text("CA security", exc)}
    finally:
        if connection is not None:
            with suppress(Exception):
                connection.disconnect()


def main() -> None:
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(security_operation(json.load(sys.stdin))))
    except Exception:
        print(json.dumps({"security": None, "error": "CA security worker failed"}))


if __name__ == "__main__":
    main()
