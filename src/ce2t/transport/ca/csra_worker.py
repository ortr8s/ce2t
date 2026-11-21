from __future__ import annotations

from contextlib import suppress
from dataclasses import replace
from typing import Any

from impacket.dcerpc.v5.dcom.oaut import SAFEARRAY, VARENUM, VARIANT, varUnion, wireVARIANTStr
from impacket.dcerpc.v5.dcomrt import DCOMANSWER, DCOMCALL, DCOMConnection, IRemUnknown
from impacket.dcerpc.v5.dtypes import DWORD, LONG, LPWSTR, PBYTE, ULONG, WSTR
from impacket.dcerpc.v5.ndr import NDRPOINTER, NDRSTRUCT
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, DCERPCException
from impacket.uuid import string_to_bin, uuidtup_to_bin

from ce2t.codecs.ca_policy import parse_policy_acl, unpack_agent_rights
from ce2t.models.ca_policy import AgentRestrictionObservation, CAServicePolicy
from ce2t.models.constants import MICROSOFT_DEFAULT_POLICY_MODULE
from ce2t.transport.rpc_worker import (
    account,
    error_code,
    error_text,
    kerberos_tickets,
    run_worker,
    split_secret,
    use_kerberos,
)

DCERPCSessionError = DCERPCException  # Impacket response decoder uses this module symbol.
ADMIN_CLASS = string_to_bin("d99e6e73-fc88-11d0-b498-00a0c90312f3")
ADMIN_INTERFACE = uuidtup_to_bin(("7fe0d935-dda6-443f-85d0-1cfb58fe41dd", "0.0"))
ERROR_FILE_NOT_FOUND = 0x80070002  # HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)


class CertBlob(NDRSTRUCT):  # type: ignore[misc]
    structure = (("cb", ULONG), ("pb", PBYTE))


class GetCAProperty(DCOMCALL):  # type: ignore[misc]
    opnum = 32
    structure = (
        ("pwszAuthority", LPWSTR), ("PropId", LONG), ("PropIndex", LONG), ("PropType", LONG),
    )


class GetCAPropertyResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("pctbPropertyValue", CertBlob), ("ErrorCode", ULONG))


class SetCAProperty(DCOMCALL):  # type: ignore[misc]
    opnum = 33
    structure = (*GetCAProperty.structure, ("pctbPropertyValue", CertBlob))


class SetCAPropertyResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("ErrorCode", ULONG),)


class GetCASecurity(DCOMCALL):  # type: ignore[misc]
    opnum = 36
    structure = (("pwszAuthority", LPWSTR),)


class GetCASecurityResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("pctbSD", CertBlob), ("ErrorCode", ULONG))


class SetCASecurity(DCOMCALL):  # type: ignore[misc]
    # MS-CSRA 3.1.4.2.7; pctbSD is a top-level [ref] CERTTRANSBLOB.
    opnum = 37
    structure = (("pwszAuthority", LPWSTR), ("pctbSD", CertBlob))


class SetCASecurityResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("ErrorCode", ULONG),)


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


class AlignedSafeArray(SAFEARRAY):  # type: ignore[misc]
    """Align SAFEARRAY to 8 bytes for SF_I8, correcting Impacket's 4-byte alignment."""

    def getAlignment(self) -> int:
        return 8


class PAlignedSafeArray(NDRPOINTER):  # type: ignore[misc]
    referent = (("Data", AlignedSafeArray),)


class ListUnion(varUnion):  # type: ignore[misc]
    # Arrays travel under the VT_ARRAY discriminant as a unique SAFEARRAY pointer.
    union = {**varUnion.union, VARENUM.VT_ARRAY: ("parray", PAlignedSafeArray)}


class ListVariantStr(wireVARIANTStr):  # type: ignore[misc]
    structure = (*wireVARIANTStr.structure[:-1], ("_varUnion", ListUnion))


class ListVariant(NDRPOINTER):  # type: ignore[misc]
    referent = (("Data", ListVariantStr),)


class GetConfigList(GetConfigEntry):
    """GetConfigEntry for REG_MULTI_SZ values, returned as VT_ARRAY | VT_BSTR."""


class GetConfigListResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (("pVariant", ListVariant), ("ErrorCode", ULONG))


def _blob(value: Any) -> bytes:
    data = b"".join(value["pb"])
    if len(data) != int(value["cb"]):
        raise ValueError("Invalid blob length")
    return data


def string_list(value: Any) -> tuple[str, ...]:
    """Decode a GetConfigEntry REG_MULTI_SZ variant."""
    kind = int(value["vt"])
    if kind == VARENUM.VT_EMPTY:
        return ()
    if kind == VARENUM.VT_BSTR:
        items = [value["_varUnion"]["bstrVal"]]
    elif kind == VARENUM.VT_ARRAY | VARENUM.VT_BSTR:
        array = value["_varUnion"]["parray"]
        if int(array["cDims"]) != 1 or int(array["uArrayStructs"]["tag"]) != VARENUM.VT_BSTR:
            raise ValueError("Unexpected string list shape")
        strings = array["uArrayStructs"]["BstrStr"]
        items = list(strings["aBstr"]) if int(strings["Size"]) else []
    else:
        raise ValueError("Unexpected string list type")
    return tuple(
        text
        for item in items
        for text in str(item["asData"]).split("\0")
        if text
    )


def collect(payload: dict[str, str]) -> CAServicePolicy:
    policy = CAServicePolicy()
    errors: list[str] = []
    connection = None
    password, lmhash, nthash = split_secret(payload)
    try:
        username, domain = account(payload)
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
            errors.append(error_text("GetCASecurity", exc))
        try:
            reply = request(GetOfficerRights())
            enabled, descriptor = unpack_agent_rights(
                _blob(reply["pctbSD"]), bool(reply["pfEnabled"])
            )
            if descriptor is not None:
                parse_policy_acl(descriptor, agents=True)
            policy = replace(
                policy, restrictions_enabled=enabled, agent_restrictions=descriptor,
                officer_restrictions_enabled=bool(reply["pfEnabled"]),
                agent_restrictions_observation=AgentRestrictionObservation(
                    "MS-CSRA", "present" if enabled else "disabled"
                ),
            )
        except Exception as exc:
            errors.append(error_text("GetOfficerRights", exc))
            policy = replace(
                policy, agent_restrictions_observation=AgentRestrictionObservation(
                    "MS-CSRA", "invalid" if isinstance(exc, ValueError) else "unreadable",
                    error_code(exc),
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
            if name != MICROSOFT_DEFAULT_POLICY_MODULE:
                raise ValueError("Custom CA policy module")
            value = config("PolicyModules\\" + name, "RequestDisposition")
            if int(value["vt"]) != 3:  # VT_I4
                raise ValueError("Unexpected request disposition type")
            policy = replace(policy, request_disposition=int(value["_varUnion"]["lVal"]))
        except Exception as exc:
            errors.append(error_text("CA issuance policy", exc))
        try:
            # An empty node path addresses the CA's own configuration key.
            value = config("", "InterfaceFlags")
            if int(value["vt"]) != 3:  # VT_I4
                raise ValueError("Unexpected interface flags type")
            policy = replace(
                policy, interface_flags=int(value["_varUnion"]["lVal"]) & 0xFFFFFFFF
            )
        except Exception as exc:
            errors.append(error_text("CA InterfaceFlags", exc))
        if policy.uses_default_policy_module():
            try:
                value = config("PolicyModules\\" + policy.policy_module, "EditFlags")
                if int(value["vt"]) != 3:  # VT_I4
                    raise ValueError("Unexpected edit flags type")
                policy = replace(policy, edit_flags=int(value["_varUnion"]["lVal"]) & 0xFFFFFFFF)
            except Exception as exc:
                errors.append(error_text("CA EditFlags", exc))
            try:
                call = GetConfigList()
                call["pwszNodePath"] = "PolicyModules\\" + policy.policy_module + "\0"
                call["pwszEntry"] = "DisableExtensionList\0"
                try:
                    extensions = string_list(request(call)["pVariant"])
                except DCERPCException as exc:
                    # Absence on the policy key already read above means none is disabled.
                    if error_code(exc) != ERROR_FILE_NOT_FOUND:
                        raise
                    extensions = ()
                policy = replace(policy, disabled_extensions=extensions)
            except Exception as exc:
                errors.append(error_text("CA DisableExtensionList", exc))
    except Exception as exc:
        errors.append(error_text("CA policy connection", exc))
    finally:
        if connection is not None:
            with suppress(Exception):
                connection.disconnect()
    return replace(policy, errors=tuple(errors))


if __name__ == "__main__":
    run_worker(collect, "CA policy worker failed")
