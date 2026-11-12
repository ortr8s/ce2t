import json
import subprocess
from dataclasses import replace
from types import SimpleNamespace

import pytest
from impacket import nt_errors, system_errors
from impacket.smbconnection import SessionError
from test_ca_policy import ace, descriptor

from ce2t.models.ca import CertificateAuthority
from ce2t.models.ca_policy import AgentRestrictionObservation, CAServicePolicy, policy_to_dict
from ce2t.transport import rpc_worker
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca import rrp_recovery_worker as ca_rrp_recovery
from ce2t.transport.ca import rrp_worker as ca_rrp
from ce2t.transport.ca.policy import CAPolicyReader

PAYLOAD = {
    "address": "192.0.2.20",
    "remote_name": "ca.example.test",
    "ca_name": "Example CA",
    "domain": "example.test",
    "username": "user@example.test",
    "secret": "private-test-secret",
    "method": "password",
}
MODULE = "CertificateAuthority_MicrosoftDefault.Policy"


def complete_policy(**changes):
    return replace(
        CAServicePolicy(
            security=descriptor(ace()),
            restrictions_enabled=False,
            policy_module=MODULE,
            request_disposition=1,
            edit_flags=0x0011014E,
            disabled_extensions=(),
            interface_flags=0x00000641,
        ),
        **changes,
    )


@pytest.mark.parametrize("failure", ["timeout", "exit", "invalid-json", "non-object", "partial"])
def test_worker_fallback_preserves_credentials_and_provenance(monkeypatch, failure):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv[-1])
        payload = json.loads(kwargs["input"])
        assert payload["username"] == PAYLOAD["username"]
        assert payload["secret"] == PAYLOAD["secret"]
        assert payload["remote_name"] == "ca.example.test"
        assert payload["address"] == "192.0.2.20"
        assert kwargs["timeout"] == 7
        assert PAYLOAD["secret"] not in repr(argv)
        if len(calls) == 1:
            if failure == "timeout":
                raise subprocess.TimeoutExpired(argv, 7)
            if failure == "exit":
                return subprocess.CompletedProcess(argv, 1, "", PAYLOAD["secret"])
            if failure == "invalid-json":
                return subprocess.CompletedProcess(argv, 0, "bad-json", "")
            if failure == "non-object":
                return subprocess.CompletedProcess(argv, 0, "[]", "")
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    policy_to_dict(CAServicePolicy(security=descriptor(), errors=("DCOM partial",)))
                ),
                "",
            )
        return subprocess.CompletedProcess(
            argv, 0, json.dumps(policy_to_dict(complete_policy())), ""
        )

    monkeypatch.setattr(subprocess, "run", run)
    result = CAPolicyReader().collect(
        CertificateAuthority("ca", "Example CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial(PAYLOAD["username"], PAYLOAD["secret"]),
        address="192.0.2.20",
        timeout=7,
    )
    assert calls == ["ce2t.transport.ca.csra_worker", "ce2t.transport.ca.rrp_worker"]
    assert result.request_disposition == 1
    assert result.reader_identity == PAYLOAD["username"]
    assert dict(result.field_sources)["request_disposition"] == "RRP"
    if failure == "partial":
        assert result.security == descriptor()  # primary denial survives fallback allow
        assert dict(result.field_sources)["security"] == "MS-CSRA"
    else:
        assert result.security == descriptor(ace())
    assert result.errors  # retain the primary failure as collection history
    assert PAYLOAD["secret"] not in repr(result)


def test_complete_dcom_does_not_contact_remote_registry(monkeypatch):
    calls = []

    def worker(module, payload, timeout):
        calls.append(module)
        return complete_policy()

    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(worker))
    policy = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial("user", "secret"),
    )
    assert calls == ["ce2t.transport.ca.csra_worker"]
    assert policy.restrictions_enabled is False
    assert set(dict(policy.field_sources).values()) == {"MS-CSRA"}


def test_fallback_never_mixes_policy_modules_or_overwrites_disabled_restrictions(monkeypatch):
    policies = iter(
        [
            CAServicePolicy(policy_module="Custom.Policy", restrictions_enabled=False),
            complete_policy(restrictions_enabled=True, agent_restrictions=descriptor()),
        ]
    )
    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(lambda *args: next(policies)))
    policy = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial("user", "secret"),
    )
    assert policy.policy_module == "Custom.Policy"
    assert policy.request_disposition is None
    assert policy.edit_flags is None
    assert policy.restrictions_enabled is False
    assert policy.agent_restrictions is None


def test_missing_dcom_edit_flags_are_recovered_from_registry(monkeypatch):
    policies = iter([complete_policy(edit_flags=None), complete_policy(edit_flags=0x0015014E)])
    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(lambda *args: next(policies)))
    policy = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial("user", "secret"),
    )
    assert policy.edit_flags == 0x0015014E
    assert dict(policy.field_sources)["edit_flags"] == "RRP"
    assert dict(policy.field_sources)["request_disposition"] == "MS-CSRA"


def fake_registry(monkeypatch, overrides=None):
    calls = []
    auth = {}
    values = {
        "Security": (ca_rrp.rrp.REG_BINARY, descriptor(ace())),
        "EnrollmentAgentRights": (ca_rrp.rrp.REG_BINARY, descriptor(ace(subjects=["S-1-1-0"]))),
        "Active": (ca_rrp.rrp.REG_SZ, MODULE + "\0"),
        "RequestDisposition": (ca_rrp.rrp.REG_DWORD, 1),
        "EditFlags": (ca_rrp.rrp.REG_DWORD, 0x0011014E),
        "DisableExtensionList": (ca_rrp.rrp.REG_MULTI_SZ, "\0"),
        "InterfaceFlags": (ca_rrp.rrp.REG_DWORD, 0x00000641),
        "OfficerRights": ca_rrp.rrp.DCERPCSessionError(
            error_code=system_errors.ERROR_FILE_NOT_FOUND
        ),
    }
    values.update(overrides or {})
    dce = SimpleNamespace(
        set_auth_level=lambda value: calls.append(("privacy", value)),
        connect=lambda: calls.append(("connect",)),
        bind=lambda value: calls.append(("bind", value)),
        disconnect=lambda: calls.append(("disconnect",)),
    )

    def smb(**kwargs):
        auth.update(kwargs)
        return SimpleNamespace(
            set_connect_timeout=lambda value: calls.append(("timeout", value)),
            get_dce_rpc=lambda: dce,
        )

    def root(connection, samDesired):
        assert connection is dce
        assert samDesired == ca_rrp.rrp.KEY_QUERY_VALUE
        calls.append(("open", "HKLM"))
        return {"phKey": "HKLM"}

    def key(connection, parent, path, samDesired):
        assert parent == "HKLM"
        assert samDesired == ca_rrp.rrp.KEY_QUERY_VALUE
        calls.append(("open", path))
        return {"phkResult": path}

    def query(connection, key, name):
        calls.append(("query", name))
        value = values[name]
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(rpc_worker.transport, "SMBTransport", smb)
    monkeypatch.setattr(ca_rrp.rrp, "hOpenLocalMachine", root)
    monkeypatch.setattr(ca_rrp.rrp, "hBaseRegOpenKey", key)
    monkeypatch.setattr(ca_rrp.rrp, "hBaseRegQueryValue", query)
    monkeypatch.setattr(ca_rrp.rrp, "hBaseRegCloseKey", lambda d, h: calls.append(("close", h)))
    return calls, auth


@pytest.mark.parametrize("method", ["password", "ntlm_hash"])
@pytest.mark.parametrize("username", ["user", "different-upn@example.test"])
def test_rrp_reads_only_ca_values_with_session_identity_and_closes_handles(
    monkeypatch, method, username
):
    calls, auth = fake_registry(monkeypatch)
    payload = dict(PAYLOAD, username=username, method=method)
    if method == "ntlm_hash":
        payload["secret"] = "a" * 32 + ":" + "b" * 32
    result = ca_rrp.collect(payload)
    assert not result.errors
    assert result.security == descriptor(ace())
    assert result.restrictions_enabled is True
    assert result.request_disposition == 1
    assert result.edit_flags == 0x0011014E
    assert result.interface_flags == 0x00000641
    assert auth["username"] == username
    assert auth["domain"] == ("" if "@" in username else "example.test")
    assert auth["remote_host"] == PAYLOAD["address"]
    assert auth["remoteName"] == PAYLOAD["remote_name"]
    assert auth["filename"] == r"\winreg"
    assert auth["password"] == (PAYLOAD["secret"] if method == "password" else "")
    if method == "ntlm_hash":
        assert auth["lmhash"] == "a" * 32
        assert auth["nthash"] == "b" * 32
    assert ("privacy", rpc_worker.RPC_C_AUTHN_LEVEL_PKT_PRIVACY) in calls
    opened = [item[1] for item in calls if item[0] == "open"]
    closed = [item[1] for item in calls if item[0] == "close"]
    assert closed == opened[::-1]
    assert calls[-1] == ("disconnect",)
    assert {item[1] for item in calls if item[0] == "query"} == {
        "Security",
        "EnrollmentAgentRights",
        "OfficerRights",
        "Active",
        "RequestDisposition",
        "EditFlags",
        "DisableExtensionList",
        "InterfaceFlags",
    }


@pytest.mark.parametrize(
    "value",
    [
        FileNotFoundError("secret in error"),
        PermissionError("secret in error"),
        ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_ACCESS_DENIED),
        ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_PATH_NOT_FOUND),
        (ca_rrp.rrp.REG_BINARY, b""),
        (ca_rrp.rrp.REG_BINARY, b"bad"),
        (ca_rrp.rrp.REG_SZ, "wrong type"),
    ],
)
def test_unconfirmed_or_invalid_agent_policy_is_unknown_not_disabled(monkeypatch, value):
    calls, _ = fake_registry(monkeypatch, {"EnrollmentAgentRights": value})
    result = ca_rrp.collect(PAYLOAD)
    assert result.restrictions_enabled is None
    assert result.agent_restrictions is None
    assert result.security is not None
    assert result.request_disposition == 1
    assert "secret in error" not in repr(result)
    assert result.errors
    assert calls[-1] == ("disconnect",)


def test_missing_agent_value_is_confirmed_absence(monkeypatch):
    calls, _ = fake_registry(monkeypatch, {
        "EnrollmentAgentRights": ca_rrp.rrp.DCERPCSessionError(
            error_code=system_errors.ERROR_FILE_NOT_FOUND
        ),
    })
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.restrictions_enabled is False
    assert policy.agent_restrictions is None
    assert policy.agent_restrictions_observation == AgentRestrictionObservation("RRP", "absent", 2)
    assert not policy.errors
    assert policy.security is not None
    assert policy.request_disposition == 1
    assert calls[-1] == ("disconnect",)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ((ca_rrp.rrp.REG_MULTI_SZ, "1.3.6.1.4.1.311.25.2\0" "2.5.29.17\0\0"),
         ("1.3.6.1.4.1.311.25.2", "2.5.29.17")),
        ((ca_rrp.rrp.REG_MULTI_SZ, "\0"), ()),
        (ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_FILE_NOT_FOUND), ()),
    ],
)
def test_disabled_extension_list_is_read_and_absence_means_none(monkeypatch, value, expected):
    fake_registry(monkeypatch, {"DisableExtensionList": value})
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.disabled_extensions == expected
    assert not policy.errors


@pytest.mark.parametrize(
    "value",
    [
        ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_ACCESS_DENIED),
        (ca_rrp.rrp.REG_SZ, "1.3.6.1.4.1.311.25.2"),
    ],
)
def test_unreadable_disabled_extension_list_stays_unknown(monkeypatch, value):
    fake_registry(monkeypatch, {"DisableExtensionList": value})
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.disabled_extensions is None
    assert policy.edit_flags == 0x0011014E
    assert policy.errors


def test_missing_dcom_disabled_extensions_are_recovered_from_registry(monkeypatch):
    policies = iter([
        complete_policy(disabled_extensions=None),
        complete_policy(disabled_extensions=("1.3.6.1.4.1.311.25.2",)),
    ])
    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(lambda *args: next(policies)))
    policy = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial("user", "secret"),
    )
    assert policy.disabled_extensions == ("1.3.6.1.4.1.311.25.2",)
    assert dict(policy.field_sources)["disabled_extensions"] == "RRP"
    assert dict(policy.field_sources)["edit_flags"] == "MS-CSRA"


def test_missing_dcom_interface_flags_are_recovered_from_registry(monkeypatch):
    policies = iter([complete_policy(interface_flags=None), complete_policy(interface_flags=0x441)])
    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(lambda *args: next(policies)))
    policy = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial("user", "secret"),
    )
    assert policy.interface_flags == 0x441
    assert dict(policy.field_sources)["interface_flags"] == "RRP"
    assert dict(policy.field_sources)["edit_flags"] == "MS-CSRA"


@pytest.mark.parametrize(
    "value",
    [
        ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_FILE_NOT_FOUND),
        ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_ACCESS_DENIED),
        (ca_rrp.rrp.REG_SZ, "0x641"),
    ],
)
def test_unreadable_interface_flags_stay_unknown(monkeypatch, value):
    fake_registry(monkeypatch, {"InterfaceFlags": value})
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.interface_flags is None
    assert policy.edit_flags == 0x0011014E
    assert policy.errors

@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_FILE_NOT_FOUND), False),
        ((ca_rrp.rrp.REG_BINARY, descriptor(ace())), True),
    ],
)
def test_officer_rights_presence_is_the_restriction_state(monkeypatch, value, expected):
    fake_registry(monkeypatch, {"OfficerRights": value})
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.officer_restrictions_enabled is expected
    assert not policy.errors


@pytest.mark.parametrize(
    "value",
    [
        ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_ACCESS_DENIED),
        (ca_rrp.rrp.REG_BINARY, b"bad"),
        (ca_rrp.rrp.REG_BINARY, descriptor(ace()) + b"\0"),
        (ca_rrp.rrp.REG_SZ, "wrong type"),
    ],
)
def test_unreadable_or_invalid_officer_rights_stay_unknown(monkeypatch, value):
    fake_registry(monkeypatch, {"OfficerRights": value})
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.officer_restrictions_enabled is None
    assert policy.security is not None
    assert policy.errors


def test_missing_dcom_officer_state_is_recovered_from_registry(monkeypatch):
    policies = iter([
        complete_policy(security=None, errors=("GetCASecurity access denied",)),
        complete_policy(officer_restrictions_enabled=False),
    ])
    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(lambda *args: next(policies)))
    policy = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test",
        CredentialMaterial("user", "secret"),
    )
    assert policy.security == descriptor(ace())
    assert policy.officer_restrictions_enabled is False
    assert dict(policy.field_sources)["security"] == "RRP"
    assert dict(policy.field_sources)["officer_restrictions_enabled"] == "RRP"


def test_missing_parent_ca_key_does_not_prove_absent_restrictions(monkeypatch):
    calls, _ = fake_registry(monkeypatch)

    def missing(*args, **kwargs):
        raise ca_rrp.rrp.DCERPCSessionError(error_code=system_errors.ERROR_FILE_NOT_FOUND)

    monkeypatch.setattr(ca_rrp.rrp, "hBaseRegOpenKey", missing)
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.restrictions_enabled is None
    assert policy.agent_restrictions_observation is None
    assert ("query", "EnrollmentAgentRights") not in calls
    assert policy.errors


@pytest.mark.parametrize(
    ("enabled", "agent_sd"), [(False, None), (True, None), (True, descriptor())]
)
def test_known_dcom_restriction_state_retains_its_descriptor_and_observation(
    monkeypatch, enabled, agent_sd
):
    observation = AgentRestrictionObservation("MS-CSRA", "present" if enabled else "disabled")
    primary = CAServicePolicy(
        restrictions_enabled=enabled, agent_restrictions=agent_sd,
        agent_restrictions_observation=observation,
    )
    fallback = complete_policy(
        restrictions_enabled=not enabled,
        agent_restrictions=descriptor() if not enabled else None,
        agent_restrictions_observation=AgentRestrictionObservation(
            "RRP", "present" if not enabled else "absent"
        ),
    )
    policies = iter([primary, fallback])
    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(lambda *args: next(policies)))
    policy = CAPolicyReader().collect(
        CertificateAuthority("ca", "CA", "ca.example.test", "", ()),
        "example.test", CredentialMaterial("user", "secret"),
    )
    assert policy.restrictions_enabled is enabled
    assert policy.agent_restrictions == agent_sd
    assert policy.agent_restrictions_observation == observation
    assert dict(policy.field_sources)["restrictions_enabled"] == "MS-CSRA"
    assert policy.security == fallback.security


def test_registry_connection_failure_is_redacted_and_stops_cleanly(monkeypatch):
    def fail(**kwargs):
        raise RuntimeError(PAYLOAD["secret"])

    monkeypatch.setattr(rpc_worker.transport, "SMBTransport", fail)
    policy = ca_rrp.collect(PAYLOAD)
    assert policy.security is None
    assert policy.restrictions_enabled is None
    assert policy.errors
    assert PAYLOAD["secret"] not in repr(policy)


def fake_pipe_start(monkeypatch, *, initial_status, trigger_status=None, retry_status=None):
    calls, _ = fake_registry(monkeypatch)
    factory = rpc_worker.transport.SMBTransport
    outcomes = iter([initial_status, retry_status])

    def connect():
        calls.append(("connect",))
        status = next(outcomes)
        if status is not None:
            raise SessionError(status)

    def open_pipe(tree, path, **kwargs):
        assert tree == "trigger-tree"
        assert path == r"\winreg"
        assert kwargs == {
            "desiredAccess": 0x12019F, "creationOption": 0x40, "fileAttributes": 0x80,
        }
        calls.append(("trigger",))
        if trigger_status is not None:
            raise SessionError(trigger_status)
        return "trigger-handle"

    def tree(share):
        assert share == "IPC$"
        calls.append(("tree",))
        return "trigger-tree"

    smb = SimpleNamespace(
        connectTree=tree,
        openFile=open_pipe,
        closeFile=lambda t, h: calls.append(("close-pipe", t, h)),
        disconnectTree=lambda t: calls.append(("close-tree", t)),
    )

    def transport(**kwargs):
        result = factory(**kwargs)
        result.get_dce_rpc().connect = connect
        result.get_smb_connection = lambda: smb
        return result

    monkeypatch.setattr(rpc_worker.transport, "SMBTransport", transport)
    monkeypatch.setattr(
        ca_rrp_recovery.time, "sleep", lambda seconds: calls.append(("sleep", seconds))
    )
    return calls


@pytest.mark.parametrize("trigger_status", [None, nt_errors.STATUS_PIPE_NOT_AVAILABLE])
@pytest.mark.parametrize("initial_status", sorted(ca_rrp.REGISTRY_PIPE_UNAVAILABLE))
def test_pipe_trigger_recovers_policy_without_scm(monkeypatch, initial_status, trigger_status):
    calls = fake_pipe_start(
        monkeypatch, initial_status=initial_status, trigger_status=trigger_status,
    )
    workers = []

    def worker(module, payload, timeout):
        workers.append(module)
        if module == "ce2t.transport.ca.csra_worker":
            return CAServicePolicy(errors=("DCOM access denied",))
        assert module == "ce2t.transport.ca.rrp_worker"  # SCM must never be needed here.
        return ca_rrp.collect(json.loads(payload))

    monkeypatch.setattr(CAPolicyReader, "_worker", staticmethod(worker))
    progress = []
    result = CAPolicyReader().collect(
        CertificateAuthority("ca", PAYLOAD["ca_name"], PAYLOAD["remote_name"], "", ()),
        PAYLOAD["domain"], CredentialMaterial(PAYLOAD["username"], PAYLOAD["secret"]),
        progress=progress.append,
    )
    assert workers == ["ce2t.transport.ca.csra_worker", "ce2t.transport.ca.rrp_worker"]
    assert result.security == descriptor(ace())
    assert result.request_disposition == 1
    assert result.rrp_connection_status is None
    assert result.errors == ("DCOM access denied",)
    assert dict(result.field_sources)["security"] == "RRP"
    assert "succeeded after winreg" in result.service_actions[-1]
    assert all(action in progress for action in result.service_actions)
    events = [call[0] for call in calls]
    assert events.count("connect") == 2
    assert events.index("trigger") < events.index("sleep") < events.index("bind")
    assert ("sleep", 1) in calls
    assert ("close-tree", "trigger-tree") in calls
    assert ("close-pipe" in events) == (trigger_status is None)
    assert calls[-1] == ("disconnect",)


@pytest.mark.parametrize("status", [nt_errors.STATUS_ACCESS_DENIED, nt_errors.STATUS_LOGON_FAILURE])
def test_authentication_and_access_failures_do_not_trigger_service(monkeypatch, status):
    calls = fake_pipe_start(monkeypatch, initial_status=status)
    result = ca_rrp.collect(PAYLOAD)
    assert result.rrp_connection_status == status
    assert not result.service_actions
    assert ("trigger",) not in calls
    assert calls.count(("connect",)) == 1
    assert calls[-1] == ("disconnect",)


def test_trigger_access_denied_stops_without_retry(monkeypatch):
    calls = fake_pipe_start(
        monkeypatch, initial_status=nt_errors.STATUS_PIPE_NOT_AVAILABLE,
        trigger_status=nt_errors.STATUS_ACCESS_DENIED,
    )
    result = ca_rrp.collect(PAYLOAD)
    assert result.rrp_connection_status == nt_errors.STATUS_ACCESS_DENIED
    assert calls.count(("connect",)) == 1
    assert ("sleep", 1) not in calls
    assert ("close-tree", "trigger-tree") in calls
    assert calls[-1] == ("disconnect",)


def test_unavailable_pipe_after_trigger_preserves_status_for_scm_recovery(monkeypatch):
    calls = fake_pipe_start(
        monkeypatch, initial_status=nt_errors.STATUS_PIPE_NOT_AVAILABLE,
        trigger_status=nt_errors.STATUS_PIPE_NOT_AVAILABLE,
        retry_status=nt_errors.STATUS_PIPE_NOT_AVAILABLE,
    )
    result = ca_rrp.collect(PAYLOAD)
    assert result.rrp_connection_status == nt_errors.STATUS_PIPE_NOT_AVAILABLE
    assert result.security is None
    assert "0xc00000ac" in result.errors[0]
    assert len(result.service_actions) == 1
    assert calls.count(("connect",)) == 2
    assert calls[-1] == ("disconnect",)
