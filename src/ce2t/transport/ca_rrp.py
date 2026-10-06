"""Read-only CA registry queries over SMB/RRP; no service-control operations."""

from __future__ import annotations

import json
import logging
import sys
from contextlib import suppress
from dataclasses import replace
from typing import Any

from impacket import system_errors
from impacket.dcerpc.v5 import rrp, transport
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY
from impacket.smbconnection import SessionError

from ce2t.enumeration.ca_policy import parse_policy_acl
from ce2t.models.ca_policy import AgentRestrictionObservation, CAServicePolicy
from ce2t.transport.ca_csra import _error, _error_code
from ce2t.transport.ca_policy import REGISTRY_PIPE_UNAVAILABLE, policy_to_dict
from ce2t.transport.ca_rrp_recovery import trigger_winreg


def _connect_registry(dce: Any, rpc_transport: Any, actions: list[str]) -> None:
    try:
        dce.connect()
        return
    except SessionError as exc:
        if _error_code(exc) not in REGISTRY_PIPE_UNAVAILABLE:
            raise

    trigger_winreg(rpc_transport.get_smb_connection(), actions)
    dce.connect()
    actions.append("RemoteRegistry connection succeeded after winreg named-pipe trigger")


def collect(payload: dict[str, str]) -> CAServicePolicy:
    policy = CAServicePolicy()
    errors: list[str] = []
    actions: list[str] = []
    dce = None
    connected = False
    handles: list[Any] = []
    password, lmhash, nthash = payload["secret"], "", ""
    if payload["method"] == "ntlm_hash":
        lmhash, separator, nthash = password.partition(":")
        if not separator:
            nthash, lmhash = lmhash, ""
        password = ""
    try:
        name = payload["ca_name"]
        if not name or any(character in name for character in "\\/\0"):
            raise ValueError("Invalid CA registry key")
        username = payload["username"].strip()
        domain = "" if "@" in username else payload["domain"]
        rpc_transport = transport.SMBTransport(
            remoteName=payload.get("remote_name") or payload["address"],
            remote_host=payload["address"],
            dstport=445,
            filename=r"\winreg",
            username=username,
            password=password,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
        )
        rpc_transport.set_connect_timeout(10)
        dce = rpc_transport.get_dce_rpc()
        dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        _connect_registry(dce, rpc_transport, actions)
        dce.bind(rrp.MSRPC_UUID_RRP)
        connected = True
        root = rrp.hOpenLocalMachine(dce, samDesired=rrp.KEY_QUERY_VALUE)["phKey"]
        handles.append(root)
        path = "SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\" + name

        def open_key(key_path: str) -> Any:
            key = rrp.hBaseRegOpenKey(dce, root, key_path, samDesired=rrp.KEY_QUERY_VALUE)[
                "phkResult"
            ]
            handles.append(key)
            return key

        def query(key: Any, value_name: str, expected_type: int) -> Any:
            kind, value = rrp.hBaseRegQueryValue(dce, key, value_name)
            if kind != expected_type:
                raise ValueError("Unexpected registry value type")
            return value

        ca_key = open_key(path)
        try:
            security = query(ca_key, "Security", rrp.REG_BINARY)
            if not isinstance(security, bytes):
                raise ValueError("Invalid CA security value")
            parse_policy_acl(security)
            policy = replace(policy, security=security)
        except Exception as exc:
            errors.append(_error("CA Security", exc))
        try:
            restrictions = query(ca_key, "EnrollmentAgentRights", rrp.REG_BINARY)
        except rrp.DCERPCSessionError as exc:
            code = _error_code(exc)
            # Only absence of this value on the already-open CA key is evidence
            # of unconfigured restrictions. Missing keys/connections are not.
            if code == system_errors.ERROR_FILE_NOT_FOUND:
                policy = replace(
                    policy, restrictions_enabled=False,
                    agent_restrictions_observation=AgentRestrictionObservation(
                        "RRP", "absent", code
                    ),
                )
            else:
                errors.append(_error("EnrollmentAgentRights", exc))
                policy = replace(
                    policy, agent_restrictions_observation=AgentRestrictionObservation(
                        "RRP", "unreadable", code
                    ),
                )
        except Exception as exc:
            errors.append(_error("EnrollmentAgentRights", exc))
            policy = replace(
                policy, agent_restrictions_observation=AgentRestrictionObservation(
                    "RRP", "invalid" if isinstance(exc, ValueError) else "unreadable",
                    _error_code(exc),
                ),
            )
        else:
            try:
                if not isinstance(restrictions, bytes):
                    raise ValueError("Invalid enrollment-agent value")
                parse_policy_acl(restrictions, agents=True)
                policy = replace(
                    policy, agent_restrictions=restrictions, restrictions_enabled=True,
                    agent_restrictions_observation=AgentRestrictionObservation("RRP", "present"),
                )
            except (ValueError, UnicodeError) as exc:
                errors.append(_error("EnrollmentAgentRights", exc))
                policy = replace(
                    policy, agent_restrictions_observation=AgentRestrictionObservation(
                        "RRP", "invalid"
                    ),
                )
        try:
            modules = open_key(path + "\\PolicyModules")
            active = query(modules, "Active", rrp.REG_SZ)
            if not isinstance(active, str):
                raise ValueError("Invalid active policy module")
            active = active.rstrip("\0")
            if not active or any(character in active for character in "\\/\0"):
                raise ValueError("Invalid policy module key")
            policy = replace(policy, policy_module=active)
            if active != "CertificateAuthority_MicrosoftDefault.Policy":
                raise ValueError("Custom CA policy module")
            module = open_key(path + "\\PolicyModules\\" + active)
            disposition = query(module, "RequestDisposition", rrp.REG_DWORD)
            if not isinstance(disposition, int) or not 0 <= disposition <= 0xFFFFFFFF:
                raise ValueError("Invalid request disposition")
            policy = replace(policy, request_disposition=disposition)
        except Exception as exc:
            errors.append(_error("CA issuance policy", exc))
    except Exception as exc:
        errors.append(_error("CA registry connection", exc))
        if not connected:
            policy = replace(policy, rrp_connection_status=_error_code(exc))
    finally:
        if dce is not None:
            for handle in reversed(handles):
                with suppress(Exception):
                    rrp.hBaseRegCloseKey(dce, handle)
            with suppress(Exception):
                dce.disconnect()
    return replace(policy, errors=tuple(errors), service_actions=tuple(actions))


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(policy_to_dict(collect(json.load(sys.stdin)))))
    except Exception:
        print(json.dumps(policy_to_dict(CAServicePolicy(errors=("CA registry worker failed",)))))
