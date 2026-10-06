from __future__ import annotations

import json
import logging
import sys
from contextlib import suppress
from dataclasses import replace
from typing import Any

from impacket.dcerpc.v5.dcom.oaut import VARIANT
from impacket.dcerpc.v5.dcomrt import DCOMANSWER, DCOMCALL, DCOMConnection, IRemUnknown
from impacket.dcerpc.v5.dtypes import DWORD, LPWSTR, PBYTE, ULONG, WSTR
from impacket.dcerpc.v5.ndr import NDRSTRUCT
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, DCERPCException
from impacket.uuid import string_to_bin, uuidtup_to_bin

from ce2t.enumeration.ca_policy import parse_policy_acl, unpack_agent_rights
from ce2t.models.ca_policy import AgentRestrictionObservation, CAServicePolicy
from ce2t.transport.ca_policy import policy_to_dict

DCERPCSessionError = DCERPCException  # Impacket response decoder uses this module symbol.
ADMIN_CLASS = string_to_bin("d99e6e73-fc88-11d0-b498-00a0c90312f3")
ADMIN_INTERFACE = uuidtup_to_bin(("7fe0d935-dda6-443f-85d0-1cfb58fe41dd", "0.0"))


class CertBlob(NDRSTRUCT):  # type: ignore[misc]
    structure = (("cb", ULONG), ("pb", PBYTE))


class GetCASecurity(DCOMCALL):  # type: ignore[misc]
    opnum = 36
    structure = (("pwszAuthority", LPWSTR),)


class GetCASecurityResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("pctbSD", CertBlob), ("ErrorCode", ULONG))


class GetOfficerRights(DCOMCALL):  # type: ignore[misc]
    opnum = 42
    structure = (("pwszAuthority", LPWSTR),)


class GetOfficerRightsResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("pfEnabled", DWORD), ("pctbSD", CertBlob), ("ErrorCode", ULONG))


class GetConfigEntry(DCOMCALL):  # type: ignore[misc]
    opnum = 44
    structure = (("pwszAuthority", LPWSTR), ("pwszNodePath", LPWSTR), ("pwszEntry", WSTR))


class GetConfigEntryResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("pVariant", VARIANT), ("ErrorCode", ULONG))


def _blob(value: Any) -> bytes:
    data = b"".join(value["pb"])
    if len(data) != int(value["cb"]):
        raise ValueError("Invalid blob length")
    return data


def _error_code(exc: Exception) -> int | None:
    # Impacket DCE/RPC uses error_code; SMB SessionError uses error/getErrorCode.
    for attribute in ("error_code", "error"):
        code = getattr(exc, attribute, None)
        if isinstance(code, int):
            return code & 0xFFFFFFFF
    return None


def _error(operation: str, exc: Exception) -> str:
    # Never stringify protocol exceptions: they may carry authentication material.
    code = _error_code(exc)
    suffix = f", status 0x{code & 0xFFFFFFFF:08x}" if isinstance(code, int) else ""
    return f"{operation} unavailable ({type(exc).__name__}{suffix})"


def collect(payload: dict[str, str]) -> CAServicePolicy:
    policy = CAServicePolicy()
    errors: list[str] = []
    connection = None
    password, lmhash, nthash = payload["secret"], "", ""
    if payload["method"] == "ntlm_hash":
        lmhash, separator, nthash = password.partition(":")
        if not separator:
            nthash, lmhash = lmhash, ""
        password = ""
    try:
        # A UPN local part need not equal sAMAccountName: preserve UPN for NTLM.
        username = payload["username"].strip()
        domain = "" if "@" in username else payload["domain"]
        connection = DCOMConnection(
            payload["address"],
            username=username,
            password=password,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
            oxidResolver=False,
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
            return interface.get_dce_rpc().request(call, interface.get_iPid())

        try:
            security = _blob(request(GetCASecurity())["pctbSD"])
            parse_policy_acl(security)
            policy = replace(policy, security=security)
        except Exception as exc:
            errors.append(_error("GetCASecurity", exc))
        try:
            reply = request(GetOfficerRights())
            enabled, descriptor = unpack_agent_rights(
                _blob(reply["pctbSD"]), bool(reply["pfEnabled"])
            )
            if descriptor is not None:
                parse_policy_acl(descriptor, agents=True)
            policy = replace(
                policy, restrictions_enabled=enabled, agent_restrictions=descriptor,
                agent_restrictions_observation=AgentRestrictionObservation(
                    "MS-CSRA", "present" if enabled else "disabled"
                ),
            )
        except Exception as exc:
            errors.append(_error("GetOfficerRights", exc))
            policy = replace(
                policy, agent_restrictions_observation=AgentRestrictionObservation(
                    "MS-CSRA", "invalid" if isinstance(exc, ValueError) else "unreadable",
                    _error_code(exc),
                ),
            )

        def config(node: str, name: str) -> Any:
            call = GetConfigEntry()
            call["pwszNodePath"] = node + "\0"
            call["pwszEntry"] = name + "\0"
            return request(call)["pVariant"]

        try:
            value = config("PolicyModules", "Active")
            if int(value["vt"]) != 8:  # VT_BSTR
                raise ValueError("Unexpected policy module type")
            name = str(value["_varUnion"]["bstrVal"]["asData"]).rstrip("\0")
            policy = replace(policy, policy_module=name)
            if name != "CertificateAuthority_MicrosoftDefault.Policy":
                raise ValueError("Custom CA policy module")
            value = config("PolicyModules\\" + name, "RequestDisposition")
            if int(value["vt"]) != 3:  # VT_I4
                raise ValueError("Unexpected request disposition type")
            policy = replace(policy, request_disposition=int(value["_varUnion"]["lVal"]))
        except Exception as exc:
            errors.append(_error("CA issuance policy", exc))
    except Exception as exc:
        errors.append(_error("CA policy connection", exc))
    finally:
        if connection is not None:
            with suppress(Exception):
                connection.disconnect()
    return replace(policy, errors=tuple(errors))


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(policy_to_dict(collect(json.load(sys.stdin)))))
    except Exception:
        print(json.dumps(policy_to_dict(CAServicePolicy(errors=("CA policy worker failed",)))))
