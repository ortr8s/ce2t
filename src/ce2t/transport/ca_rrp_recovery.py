from __future__ import annotations

import json
import logging
import sys
import time
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from impacket.dcerpc.v5 import scmr, transport
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY
from impacket.smbconnection import SessionError

from ce2t.models.ca_policy import CAServicePolicy
from ce2t.transport.ca_csra import _error, _error_code
from ce2t.transport.ca_policy import REGISTRY_PIPE_UNAVAILABLE, policy_to_dict


def trigger_winreg(smb: Any, actions: list[str]) -> None:
    actions.append("RemoteRegistry unavailable; attempting winreg named-pipe trigger")
    tree = smb.connectTree("IPC$")
    try:
        try:
            handle = smb.openFile(
                tree, r"\winreg", desiredAccess=0x12019F,
                creationOption=0x40, fileAttributes=0x80,
            )
        except SessionError as exc:
            if _error_code(exc) not in REGISTRY_PIPE_UNAVAILABLE:
                raise
        else:
            smb.closeFile(tree, handle)
        time.sleep(1)
    finally:
        with suppress(Exception):
            smb.disconnectTree(tree)


@dataclass
class ServiceRestoreState:
    original_start_type: int
    restore_start_type: bool = False
    stop_after: bool = False

    def save(self, path: Path) -> None:
        # Replace atomically before each RPC mutation so a killed worker leaves
        # either a complete prior record or the complete new rollback intent.
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(asdict(self)))
        temporary.replace(path)


def _status(dce: Any, handle: Any) -> int:
    return int(scmr.hRQueryServiceStatus(dce, handle)["lpServiceStatus"]["dwCurrentState"])


def _wait(dce: Any, handle: Any, expected: int) -> None:
    deadline = time.monotonic() + 10
    while _status(dce, handle) != expected:
        if time.monotonic() >= deadline:
            raise TimeoutError("RemoteRegistry state transition timed out")
        time.sleep(0.25)


def operate(payload: dict[str, str]) -> CAServicePolicy:
    errors: list[str] = []
    actions: list[str] = []
    dce = None
    handles: list[Any] = []
    action = payload.get("service_action", "")
    try:
        if action not in {"enable", "restore"}:
            raise ValueError("Unsupported service action")
        journal = Path(payload["service_journal"])
        state = None
        if action == "restore":
            state = ServiceRestoreState(**json.loads(journal.read_text()))
            if state.original_start_type not in {
                scmr.SERVICE_AUTO_START,
                scmr.SERVICE_DEMAND_START,
                scmr.SERVICE_DISABLED,
            }:
                raise ValueError("Invalid original RemoteRegistry startup type")
            if not state.stop_after and not state.restore_start_type:
                return CAServicePolicy(service_actions=("RemoteRegistry: no changes to restore",))
        username = payload["username"].strip()
        password, lmhash, nthash = payload["secret"], "", ""
        if payload["method"] == "ntlm_hash":
            lmhash, separator, nthash = password.partition(":")
            if not separator:
                nthash, lmhash = lmhash, ""
            password = ""
        rpc_transport = transport.SMBTransport(
            remoteName=payload.get("remote_name") or payload["address"],
            remote_host=payload["address"],
            dstport=445,
            filename=r"\svcctl",
            username=username,
            password=password,
            domain="" if "@" in username else payload["domain"],
            lmhash=lmhash,
            nthash=nthash,
        )
        rpc_transport.set_connect_timeout(10)
        dce = rpc_transport.get_dce_rpc()
        dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        dce.connect()
        dce.bind(scmr.MSRPC_UUID_SCMR)
        manager = scmr.hROpenSCManagerW(dce, dwDesiredAccess=scmr.SC_MANAGER_CONNECT)["lpScHandle"]
        handles.append(manager)

        def open_service(access: int) -> Any:
            handle = scmr.hROpenServiceW(dce, manager, "RemoteRegistry\0", dwDesiredAccess=access)[
                "lpServiceHandle"
            ]
            handles.append(handle)
            return handle

        query_rights = scmr.SERVICE_QUERY_STATUS | scmr.SERVICE_QUERY_CONFIG
        handle = open_service(query_rights)
        if action == "enable":
            current = _status(dce, handle)
            if current == scmr.SERVICE_RUNNING:
                return CAServicePolicy(
                    service_actions=("RemoteRegistry already running; no changes",)
                )
            if current != scmr.SERVICE_STOPPED:
                raise ValueError("RemoteRegistry is not in a stable stopped/running state")
            start_type = int(
                scmr.hRQueryServiceConfigW(dce, handle)["lpServiceConfig"]["dwStartType"]
            )
            if start_type not in {
                scmr.SERVICE_AUTO_START,
                scmr.SERVICE_DEMAND_START,
                scmr.SERVICE_DISABLED,
            }:
                raise ValueError("Unsupported RemoteRegistry startup type")
            access = query_rights | scmr.SERVICE_START | scmr.SERVICE_STOP
            if start_type == scmr.SERVICE_DISABLED:
                access |= scmr.SERVICE_CHANGE_CONFIG
            # Obtain both start and cleanup rights before making any changes.
            handle = open_service(access)
            if _status(dce, handle) != scmr.SERVICE_STOPPED:
                raise ValueError("RemoteRegistry state changed before activation")
            if (
                int(scmr.hRQueryServiceConfigW(dce, handle)["lpServiceConfig"]["dwStartType"])
                != start_type
            ):
                raise ValueError("RemoteRegistry configuration changed before activation")
            state = ServiceRestoreState(original_start_type=start_type)
            state.save(journal)
            actions.append(f"RemoteRegistry original state: stopped, startup_type={start_type}")
            if start_type == scmr.SERVICE_DISABLED:
                state.restore_start_type = True
                state.save(journal)
                scmr.hRChangeServiceConfigW(dce, handle, dwStartType=scmr.SERVICE_DEMAND_START)
                actions.append("RemoteRegistry temporarily changed from disabled to manual start")
            state.stop_after = True
            state.save(journal)
            scmr.hRStartServiceW(dce, handle)
            _wait(dce, handle, scmr.SERVICE_RUNNING)
            time.sleep(1)  # Allow the registry pipe to become available after service startup.
            actions.append("RemoteRegistry temporarily started")
        else:
            assert state is not None
            access = query_rights
            if state.stop_after:
                access |= scmr.SERVICE_STOP
            if state.restore_start_type:
                access |= scmr.SERVICE_CHANGE_CONFIG
            handle = open_service(access)
            if state.stop_after:
                try:
                    current = _status(dce, handle)
                    if current == scmr.SERVICE_START_PENDING:
                        _wait(dce, handle, scmr.SERVICE_RUNNING)
                        current = scmr.SERVICE_RUNNING
                    if current not in {scmr.SERVICE_STOPPED, scmr.SERVICE_STOP_PENDING}:
                        scmr.hRControlService(dce, handle, scmr.SERVICE_CONTROL_STOP)
                    _wait(dce, handle, scmr.SERVICE_STOPPED)
                    actions.append("RemoteRegistry restored to stopped")
                except Exception as exc:
                    errors.append(_error("RemoteRegistry stop/restore", exc))
            # Restore startup configuration even if stopping the service failed.
            if state.restore_start_type:
                try:
                    scmr.hRChangeServiceConfigW(dce, handle, dwStartType=state.original_start_type)
                    actual = int(
                        scmr.hRQueryServiceConfigW(dce, handle)["lpServiceConfig"]["dwStartType"]
                    )
                    if actual != state.original_start_type:
                        raise ValueError("RemoteRegistry startup restoration not confirmed")
                    actions.append("RemoteRegistry startup type restored to disabled")
                except Exception as exc:
                    errors.append(_error("RemoteRegistry startup-type restore", exc))
    except Exception as exc:
        errors.append(
            _error(f"RemoteRegistry {action} via SCM (service-control rights required)", exc)
        )
    finally:
        if dce is not None:
            for handle in reversed(handles):
                with suppress(Exception):
                    scmr.hRCloseServiceHandle(dce, handle)
            with suppress(Exception):
                dce.disconnect()
    return CAServicePolicy(errors=tuple(errors), service_actions=tuple(actions))


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(policy_to_dict(operate(json.load(sys.stdin)))))
    except Exception:
        print(
            json.dumps(policy_to_dict(CAServicePolicy(errors=("Registry service worker failed",))))
        )
