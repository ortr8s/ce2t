"""Isolated MS-CSRA reads and guarded CA property writes; no write retries."""
from __future__ import annotations

import json
import logging
import sys
from contextlib import suppress
from typing import Any

from impacket.dcerpc.v5.dcomrt import DCOMConnection, IRemUnknown
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, DCERPCException

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.codecs.ca_security import same_security
from ce2t.codecs.ca_templates import parse_templates, same_templates
from ce2t.transport.ca.csra_worker import (
    ADMIN_CLASS,
    ADMIN_INTERFACE,
    GetCAProperty,
    GetCASecurity,
    SetCAProperty,
    SetCASecurity,
    _blob,
)
from ce2t.transport.rpc_worker import (
    account,
    error_text,
    kerberos_tickets,
    split_secret,
    use_kerberos,
)


def security_operation(payload: dict[str, Any]) -> dict[str, Any]:
    connection = None
    try:
        operation = payload["operation"]
        if operation not in {"read", "write"}:
            raise ValueError("Invalid CA security operation")
        property_name = payload.get("property", "security")
        if property_name not in {"security", "templates"}:
            raise ValueError("Invalid CA property")
        templates = property_name == "templates"

        def validate(data: bytes) -> None:
            if templates:
                parse_templates(data)
            else:
                parse_policy_acl(data)

        def matches(left: bytes, right: bytes) -> bool:
            return same_templates(left, right) if templates else same_security(left, right)

        expected = target = b""
        if operation == "write":
            expected = bytes.fromhex(payload["expected"])
            target = bytes.fromhex(payload["security"])
            validate(expected)
            validate(target)
        username, domain = account(payload)
        password, lmhash, nthash = split_secret(payload)
        connection = DCOMConnection(
            (payload.get("remote_name") or payload["address"])
            if payload["method"] == "kerberos" else payload["address"],
            username=username, password=password, domain=domain,
            lmhash=lmhash, nthash=nthash, oxidResolver=False,
            authLevel=RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            remoteHost=payload["address"],
            doKerberos=use_kerberos(payload),
            kdcHost=payload.get("kdc_host") or None,
            **kerberos_tickets(payload),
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
            if templates:
                call = GetCAProperty()
                call["PropId"], call["PropIndex"], call["PropType"] = 0x1D, 0, 4
                data = _blob(request(call)["pctbPropertyValue"])
            else:
                data = _blob(request(GetCASecurity())["pctbSD"])
            validate(data)
            return data

        current = read()
        if operation == "write":
            if not matches(current, expected):
                return {"security": None, "error": f"CA {property_name} changed; write blocked"}
            call: Any = SetCAProperty() if templates else SetCASecurity()
            blob = "pctbPropertyValue" if templates else "pctbSD"
            if templates:
                call["PropId"], call["PropIndex"], call["PropType"] = 0x1D, 0, 4
            call[blob]["cb"] = len(target)
            call[blob]["pb"] = target
            request(call)
            current = read()
            if not matches(current, target):
                return {"security": None, "error": f"CA {property_name} read-back mismatch"}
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
