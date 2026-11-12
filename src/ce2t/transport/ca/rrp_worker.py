from __future__ import annotations

from contextlib import suppress
from dataclasses import replace
from typing import Any

from impacket import system_errors
from impacket.dcerpc.v5 import rrp
from impacket.smbconnection import SessionError

from ce2t.codecs.ca_policy import descriptor_size, parse_policy_acl
from ce2t.models.ca_policy import AgentRestrictionObservation, CAServicePolicy
from ce2t.models.constants import MICROSOFT_DEFAULT_POLICY_MODULE
from ce2t.transport.ca.rrp_recovery_worker import trigger_winreg
from ce2t.transport.rpc_worker import (
    REGISTRY_PIPE_UNAVAILABLE,
    error_code,
    error_text,
    run_worker,
    smb_rpc,
)


def _connect_registry(dce: Any, rpc_transport: Any, actions: list[str]) -> None:
    try:
        dce.connect()
        return
    except SessionError as exc:
        if error_code(exc) not in REGISTRY_PIPE_UNAVAILABLE:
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
    try:
        name = payload["ca_name"]
        if not name or any(character in name for character in "\\/\0"):
            raise ValueError("Invalid CA registry key")
        rpc_transport, dce = smb_rpc(payload, r"\winreg")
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
            errors.append(error_text("CA Security", exc))
        try:
            restrictions = query(ca_key, "EnrollmentAgentRights", rrp.REG_BINARY)
        except rrp.DCERPCSessionError as exc:
            code = error_code(exc)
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
                errors.append(error_text("EnrollmentAgentRights", exc))
                policy = replace(
                    policy, agent_restrictions_observation=AgentRestrictionObservation(
                        "RRP", "unreadable", code
                    ),
                )
        except Exception as exc:
            errors.append(error_text("EnrollmentAgentRights", exc))
            policy = replace(
                policy, agent_restrictions_observation=AgentRestrictionObservation(
                    "RRP", "invalid" if isinstance(exc, ValueError) else "unreadable",
                    error_code(exc),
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
                errors.append(error_text("EnrollmentAgentRights", exc))
                policy = replace(
                    policy, agent_restrictions_observation=AgentRestrictionObservation(
                        "RRP", "invalid"
                    ),
                )
        try:
            officers = query(ca_key, "OfficerRights", rrp.REG_BINARY)
            # Enabled restrictions alone keep ESC7 unknown.
            if not isinstance(officers, bytes) or descriptor_size(officers) != len(officers):
                raise ValueError("Invalid officer rights value")
            policy = replace(policy, officer_restrictions_enabled=True)
        except rrp.DCERPCSessionError as exc:
            # Only absence on the open CA key means disabled.
            if error_code(exc) == system_errors.ERROR_FILE_NOT_FOUND:
                policy = replace(policy, officer_restrictions_enabled=False)
            else:
                errors.append(error_text("OfficerRights", exc))
        except Exception as exc:
            errors.append(error_text("OfficerRights", exc))
        try:
            interface_flags = query(ca_key, "InterfaceFlags", rrp.REG_DWORD)
            if not isinstance(interface_flags, int) or not 0 <= interface_flags <= 0xFFFFFFFF:
                raise ValueError("Invalid interface flags")
            policy = replace(policy, interface_flags=interface_flags)
        except Exception as exc:
            errors.append(error_text("CA InterfaceFlags", exc))
        try:
            modules = open_key(path + "\\PolicyModules")
            active = query(modules, "Active", rrp.REG_SZ)
            if not isinstance(active, str):
                raise ValueError("Invalid active policy module")
            active = active.rstrip("\0")
            if not active or any(character in active for character in "\\/\0"):
                raise ValueError("Invalid policy module key")
            policy = replace(policy, policy_module=active)
            if active != MICROSOFT_DEFAULT_POLICY_MODULE:
                raise ValueError("Custom CA policy module")
            module = open_key(path + "\\PolicyModules\\" + active)
            disposition = query(module, "RequestDisposition", rrp.REG_DWORD)
            if not isinstance(disposition, int) or not 0 <= disposition <= 0xFFFFFFFF:
                raise ValueError("Invalid request disposition")
            policy = replace(policy, request_disposition=disposition)
        except Exception as exc:
            errors.append(error_text("CA issuance policy", exc))
        if policy.uses_default_policy_module():
            try:
                module = open_key(path + "\\PolicyModules\\" + policy.policy_module)
                edit_flags = query(module, "EditFlags", rrp.REG_DWORD)
                if not isinstance(edit_flags, int) or not 0 <= edit_flags <= 0xFFFFFFFF:
                    raise ValueError("Invalid edit flags")
                policy = replace(policy, edit_flags=edit_flags)
            except Exception as exc:
                errors.append(error_text("CA EditFlags", exc))
            try:
                module = open_key(path + "\\PolicyModules\\" + policy.policy_module)
                try:
                    extensions = query(module, "DisableExtensionList", rrp.REG_MULTI_SZ)
                except rrp.DCERPCSessionError as exc:
                    # Absence on the open policy key means no extension is disabled.
                    if error_code(exc) != system_errors.ERROR_FILE_NOT_FOUND:
                        raise
                    extensions = ""
                if not isinstance(extensions, str):
                    raise ValueError("Invalid disabled extension list")
                policy = replace(
                    policy,
                    disabled_extensions=tuple(item for item in extensions.split("\0") if item),
                )
            except Exception as exc:
                errors.append(error_text("CA DisableExtensionList", exc))
    except Exception as exc:
        errors.append(error_text("CA registry connection", exc))
        if not connected:
            policy = replace(policy, rrp_connection_status=error_code(exc))
    finally:
        if dce is not None:
            for handle in reversed(handles):
                with suppress(Exception):
                    rrp.hBaseRegCloseKey(dce, handle)
            with suppress(Exception):
                dce.disconnect()
    return replace(policy, errors=tuple(errors), service_actions=tuple(actions))


if __name__ == "__main__":
    run_worker(collect, "CA registry worker failed")
