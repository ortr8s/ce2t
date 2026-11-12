import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from impacket import nt_errors
from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket.smbconnection import SessionError
from test_ca_rrp import PAYLOAD, complete_policy

from ce2t.models.ca import CertificateAuthority
from ce2t.models.ca_policy import CAServicePolicy, policy_to_dict
from ce2t.transport import rpc_worker
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca import rrp_recovery_worker as ca_rrp_recovery
from ce2t.transport.ca import rrp_worker as ca_rrp
from ce2t.transport.ca.policy import CAPolicyReader
from ce2t.transport.ca.rrp_recovery_worker import ServiceRestoreState
from ce2t.transport.rpc_worker import error_text

scmr = ca_rrp_recovery.scmr


def fake_service(monkeypatch, tmp_path, *, running=False, startup=4, fail=None):
    state = {
        "status": scmr.SERVICE_RUNNING if running else scmr.SERVICE_STOPPED,
        "startup": startup,
    }
    calls = []
    journal = tmp_path / "service.json"
    payload = dict(PAYLOAD, service_action="enable", service_journal=str(journal))
    dce = SimpleNamespace(
        set_auth_level=lambda level: None,
        connect=lambda: None,
        bind=lambda interface: calls.append(("bind", interface)),
        disconnect=lambda: calls.append(("disconnect",)),
    )

    def smb(**kwargs):
        assert kwargs["filename"] == r"\svcctl"
        assert kwargs["username"] == PAYLOAD["username"]
        assert kwargs["password"] == PAYLOAD["secret"]
        assert kwargs["domain"] == ""
        return SimpleNamespace(set_connect_timeout=lambda t: None, get_dce_rpc=lambda: dce)

    def open_manager(connection, dwDesiredAccess):
        assert dwDesiredAccess == scmr.SC_MANAGER_CONNECT
        return {"lpScHandle": "manager"}

    def open_service(connection, manager, name, dwDesiredAccess):
        assert name == "RemoteRegistry\0"
        assert dwDesiredAccess != scmr.SERVICE_ALL_ACCESS
        if fail == "permission" and dwDesiredAccess & scmr.SERVICE_START:
            raise DCERPCException(error_code=5)
        calls.append(("open", dwDesiredAccess))
        return {"lpServiceHandle": "service"}

    def change(connection, handle, dwStartType):
        saved = json.loads(journal.read_text())
        assert saved["restore_start_type"] is True
        assert saved["original_start_type"] == startup
        calls.append(("change", dwStartType))
        state["startup"] = dwStartType

    def start(connection, handle):
        saved = json.loads(journal.read_text())
        assert saved["stop_after"] is True
        calls.append(("start",))
        if fail == "start":
            raise DCERPCException(error_code=5)
        state["status"] = scmr.SERVICE_RUNNING

    def stop(connection, handle, control):
        assert control == scmr.SERVICE_CONTROL_STOP
        calls.append(("stop",))
        if fail == "stop":
            raise DCERPCException(error_code=5)
        state["status"] = scmr.SERVICE_STOPPED

    monkeypatch.setattr(rpc_worker.transport, "SMBTransport", smb)
    monkeypatch.setattr(scmr, "hROpenSCManagerW", open_manager)
    monkeypatch.setattr(scmr, "hROpenServiceW", open_service)
    monkeypatch.setattr(
        scmr,
        "hRQueryServiceStatus",
        lambda *a: {"lpServiceStatus": {"dwCurrentState": state["status"]}},
    )
    monkeypatch.setattr(
        scmr,
        "hRQueryServiceConfigW",
        lambda *a: {"lpServiceConfig": {"dwStartType": state["startup"]}},
    )
    monkeypatch.setattr(scmr, "hRChangeServiceConfigW", change)
    monkeypatch.setattr(scmr, "hRStartServiceW", start)
    monkeypatch.setattr(scmr, "hRControlService", stop)
    monkeypatch.setattr(scmr, "hRCloseServiceHandle", lambda *a: calls.append(("close",)))
    monkeypatch.setattr(ca_rrp_recovery.time, "sleep", lambda _: None)
    return payload, state, calls, journal


@pytest.mark.parametrize(
    "startup", [scmr.SERVICE_DISABLED, scmr.SERVICE_DEMAND_START, scmr.SERVICE_AUTO_START]
)
def test_stopped_service_is_temporarily_started_and_original_state_restored(
    monkeypatch, tmp_path, startup
):
    payload, state, calls, journal = fake_service(monkeypatch, tmp_path, startup=startup)
    enabled = ca_rrp_recovery.operate(payload)
    assert not enabled.errors
    assert state["status"] == scmr.SERVICE_RUNNING
    assert journal.exists()
    assert PAYLOAD["secret"] not in journal.read_text()
    restored = ca_rrp_recovery.operate(dict(payload, service_action="restore"))
    assert not restored.errors
    assert state == {"status": scmr.SERVICE_STOPPED, "startup": startup}
    changes = [call for call in calls if call[0] == "change"]
    assert changes == ([("change", 3), ("change", 4)] if startup == 4 else [])
    assert calls.count(("start",)) == calls.count(("stop",)) == 1
    assert calls.count(("disconnect",)) == 2


def test_running_service_is_never_changed_or_scheduled_for_stop(monkeypatch, tmp_path):
    payload, state, calls, journal = fake_service(monkeypatch, tmp_path, running=True)
    result = ca_rrp_recovery.operate(payload)
    assert not result.errors
    assert "already running" in result.service_actions[0]
    assert not journal.exists()
    assert not any(call[0] in {"start", "stop", "change"} for call in calls)
    assert state["status"] == scmr.SERVICE_RUNNING


def test_service_permissions_checked_before_any_mutation(monkeypatch, tmp_path):
    payload, state, calls, journal = fake_service(monkeypatch, tmp_path, fail="permission")
    result = ca_rrp_recovery.operate(payload)
    assert result.errors
    assert "service-control rights required" in result.errors[0]
    assert "0x00000005" in result.errors[0]
    assert not journal.exists()
    assert state == {"status": scmr.SERVICE_STOPPED, "startup": scmr.SERVICE_DISABLED}
    assert not any(call[0] in {"start", "stop", "change"} for call in calls)


def test_start_failure_after_enabling_still_restores_disabled_configuration(monkeypatch, tmp_path):
    payload, state, calls, journal = fake_service(monkeypatch, tmp_path, fail="start")
    result = ca_rrp_recovery.operate(payload)
    assert result.errors and journal.exists()
    assert state["startup"] == scmr.SERVICE_DEMAND_START
    restored = ca_rrp_recovery.operate(dict(payload, service_action="restore"))
    assert not restored.errors
    assert state == {"status": scmr.SERVICE_STOPPED, "startup": scmr.SERVICE_DISABLED}


def test_stop_failure_is_reported_but_startup_type_is_still_restored(monkeypatch, tmp_path):
    payload, state, calls, journal = fake_service(monkeypatch, tmp_path, fail="stop")
    assert not ca_rrp_recovery.operate(payload).errors
    result = ca_rrp_recovery.operate(dict(payload, service_action="restore"))
    assert result.errors
    assert "stop/restore" in result.errors[0]
    assert state["startup"] == scmr.SERVICE_DISABLED
    assert state["status"] == scmr.SERVICE_RUNNING


@pytest.mark.parametrize("failure", [None, "enable-timeout", "read-timeout", "restore-timeout"])
def test_parent_restores_after_success_or_worker_timeout(monkeypatch, failure):
    calls = []
    journals = []
    progress = []

    def run(argv, **kwargs):
        payload = json.loads(kwargs["input"])
        assert payload["secret"] == PAYLOAD["secret"]
        assert PAYLOAD["secret"] not in repr(argv)
        module = argv[-1]
        action = payload.get("service_action", "")
        calls.append((module.rsplit(".", 1)[-1], action))
        if module.endswith("csra_worker"):
            result = CAServicePolicy(errors=("DCOM unavailable",))
        elif module.endswith("rrp_worker") and not journals:
            result = CAServicePolicy(
                errors=("Pipe unavailable",),
                rrp_connection_status=nt_errors.STATUS_PIPE_NOT_AVAILABLE,
            )
        elif action == "enable":
            journal = Path(payload["service_journal"])
            journals.append(journal)
            ServiceRestoreState(4, restore_start_type=True, stop_after=True).save(journal)
            if failure == "enable-timeout":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            result = CAServicePolicy(service_actions=("RemoteRegistry temporarily started",))
        elif action == "restore":
            assert journals[0].exists()
            if failure == "restore-timeout":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            result = CAServicePolicy(service_actions=("RemoteRegistry restored",))
        else:
            assert module.endswith("rrp_worker")
            if failure == "read-timeout":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            result = complete_policy()
        return subprocess.CompletedProcess(argv, 0, json.dumps(policy_to_dict(result)), "")

    monkeypatch.setattr(subprocess, "run", run)
    result = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial(PAYLOAD["username"], PAYLOAD["secret"]),
        progress=progress.append,
    )
    assert calls[-1] == ("rrp_recovery_worker", "restore")
    assert all(not path.exists() for path in journals)
    assert PAYLOAD["secret"] not in repr(result)
    if failure == "restore-timeout":
        assert any("restoration NOT confirmed" in error for error in result.errors)
        assert any("startup_type=4" in error for error in result.errors)
        assert any("restoration NOT confirmed" in message for message in progress)
    else:
        assert "RemoteRegistry restored" in result.service_actions
    if failure in {None, "restore-timeout"}:
        assert result.security is not None
    else:
        assert result.security is None


@pytest.mark.parametrize(
    "status", [nt_errors.STATUS_ACCESS_DENIED, nt_errors.STATUS_LOGON_FAILURE, None]
)
def test_parent_does_not_start_service_on_auth_or_unknown_errors(monkeypatch, status):
    calls = []

    def worker(module, payload, timeout):
        calls.append(module)
        return CAServicePolicy(errors=("Unavailable",), rrp_connection_status=status)

    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(worker))
    CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial("user", "secret"),
    )
    assert calls == ["ce2t.transport.ca.csra_worker", "ce2t.transport.ca.rrp_worker"]


def test_smb_error_status_is_reported_and_captured_without_exception_text(monkeypatch):
    def fail(**kwargs):
        raise SessionError(nt_errors.STATUS_OBJECT_NAME_NOT_FOUND)

    monkeypatch.setattr(rpc_worker.transport, "SMBTransport", fail)
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.rrp_connection_status == nt_errors.STATUS_OBJECT_NAME_NOT_FOUND
    assert "0xc0000034" in policy.errors[0]
    assert "0xc0000022" in error_text("SMB", SessionError(nt_errors.STATUS_ACCESS_DENIED))


def test_parent_cleans_up_on_operator_interrupt(monkeypatch):
    calls = []

    def worker(module, payload, timeout):
        settings = json.loads(payload)
        action = settings.get("service_action", "")
        calls.append(action or module)
        if action == "enable":
            ServiceRestoreState(4, restore_start_type=True, stop_after=True).save(
                Path(settings["service_journal"])
            )
            return CAServicePolicy()
        if action == "restore":
            return CAServicePolicy(service_actions=("RemoteRegistry restored",))
        raise KeyboardInterrupt

    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(worker))
    progress = []
    with pytest.raises(KeyboardInterrupt):
        CAPolicyReader()._recover_registry(
            json.dumps(PAYLOAD), CAServicePolicy(), 30, progress.append
        )
    assert calls == ["enable", "ce2t.transport.ca.rrp_worker", "restore"]
    assert progress[-1] == "RemoteRegistry restored"
