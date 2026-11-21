from __future__ import annotations

import json
import subprocess

import pytest
from impacket.dcerpc.v5.dcomrt import ORPCTHIS
from impacket.dcerpc.v5.dtypes import NULL
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, DCERPC_v5
from impacket.uuid import uuidtup_to_bin

from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.enrollment import admin_worker as cert_admin_worker
from ce2t.transport.enrollment.admin import CertificateAdministrator

SECRET = "never-log-this-password"


def _driver():
    return CertificateAdministrator().resubmit(
        ca_name="TEST-CA", ca_host="ca01.example.test", address="", request_id=7,
        domain="example.test", credentials=CredentialMaterial("operator", SECRET),
    )


def _completed(payload, returncode=0):
    return subprocess.CompletedProcess([], returncode, json.dumps(payload), SECRET)


def test_driver_passes_credentials_only_on_stdin_and_keeps_raw_disposition(monkeypatch):
    seen = []

    def run(argv, **kwargs):
        seen.append((argv, kwargs))
        return _completed({"disposition": 0x80094003, "errors": []})

    monkeypatch.setattr("ce2t.transport.enrollment.admin.subprocess.run", run)
    result = _driver()

    assert result.disposition == 0x80094003
    assert len(seen) == 1
    argv, kwargs = seen[0]
    assert argv[-2:] == ["-m", "ce2t.transport.enrollment.admin_worker"]
    assert SECRET not in " ".join(argv)
    assert kwargs["timeout"] == 60
    assert json.loads(kwargs["input"]) == {
        "ca_name": "TEST-CA", "address": "ca01.example.test", "request_id": 7,
        "domain": "example.test", "username": "operator", "secret": SECRET,
        "method": "password", "kdc_host": "", "remote_name": "ca01.example.test",
    }
    assert SECRET not in repr(result)


@pytest.mark.parametrize("payload", [
    [], {}, {"disposition": "issued"}, {"disposition": True}, {"disposition": -1},
    {"disposition": 0x100000000}, {"disposition": None},
    {"disposition": 3, "errors": "not a list"},
])
def test_driver_rejects_malformed_outcomes(monkeypatch, payload):
    monkeypatch.setattr(
        "ce2t.transport.enrollment.admin.subprocess.run", lambda *a, **kw: _completed(payload)
    )
    result = _driver()
    assert result.disposition is None
    assert "malformed" in result.errors[0]
    assert SECRET not in repr(result)


@pytest.mark.parametrize("failure", ["timeout", "exit", "invalid_json"])
def test_driver_failure_is_unknown_and_never_retried(monkeypatch, failure):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=SECRET)
        if failure == "exit":
            return _completed(SECRET, returncode=1)
        return subprocess.CompletedProcess([], 0, SECRET, SECRET)

    monkeypatch.setattr("ce2t.transport.enrollment.admin.subprocess.run", run)
    result = _driver()
    assert result.disposition is None
    assert result.errors
    assert len(calls) == 1
    assert SECRET not in repr(result)


class WireDce:
    """Use Impacket's real response decoder with an in-memory RPC response."""

    NDR64Syntax = DCERPC_v5.NDR64Syntax
    transfer_syntax = uuidtup_to_bin(("8a885d04-1ceb-11c9-9fe8-08002b104860", "2.0"))
    request = DCERPC_v5.request

    def __init__(self, response):
        self.response = response
        self.calls = []

    def call(self, opnum, body, uuid):
        self.calls.append((opnum, body.getData(), uuid))

    def recv(self):
        return self.response


class FakeInterface:
    def __init__(self, dce):
        self.dce = dce
        self.connected_to = None
        self.auth_level = None

    def get_cinstance(self):
        return self

    def set_auth_level(self, level):
        self.auth_level = level

    def get_ORPCthis(self):  # noqa: N802
        header = ORPCTHIS()
        header["extensions"] = NULL
        return header

    def connect(self, iid):
        self.connected_to = iid

    def get_dce_rpc(self):
        return self.dce

    def get_iPid(self):  # noqa: N802
        return b"i" * 16


class FakeConnection:
    def __init__(self, remote):
        self.remote = remote
        self.activated = None
        self.disconnected = False

    def CoCreateInstanceEx(self, clsid, iid):  # noqa: N802
        self.activated = (clsid, iid)
        return self.remote

    def disconnect(self):
        self.disconnected = True


def _worker(monkeypatch, code=3, hresult=0, **payload):
    response = cert_admin_worker.ResubmitRequestResponse()
    response["ORPCthat"]["extensions"] = NULL
    response["pdwDisposition"] = code
    response["ErrorCode"] = hresult
    dce = WireDce(response.getData())
    remote = FakeInterface(dce)
    connection = FakeConnection(remote)
    settings = {}

    def connect(address, **kwargs):
        settings.update(address=address, **kwargs)
        return connection

    monkeypatch.setattr(cert_admin_worker, "DCOMConnection", connect)
    monkeypatch.setattr(cert_admin_worker, "IRemUnknown", lambda interface: interface)
    result = cert_admin_worker.resubmit({
        "ca_name": "TEST-CA", "address": "192.0.2.50", "request_id": 7,
        "domain": "example.test", "username": "operator", "secret": SECRET,
        "method": "password", **payload,
    })
    return result, dce, remote, connection, settings


@pytest.mark.parametrize("code", [2, 3, 5, 0x80094003, 0x80094004, 0x80094800])
def test_worker_serializes_admin_call_and_preserves_disposition(monkeypatch, code):
    result, dce, remote, connection, settings = _worker(monkeypatch, code)
    assert result == {"disposition": code, "errors": []}
    assert len(dce.calls) == 1
    opnum, data, ipid = dce.calls[0]
    request = cert_admin_worker.ResubmitRequest(data)
    assert opnum == 5
    assert request["dwRequestId"] == 7
    assert request["pwszAuthority"] == "TEST-CA\0"
    assert ipid == b"i" * 16
    assert connection.activated == (
        cert_admin_worker.ADMIN_CLASS,
        uuidtup_to_bin(("d99e6e71-fc88-11d0-b498-00a0c90312f3", "0.0")),
    )
    assert remote.connected_to == cert_admin_worker.ADMIN_INTERFACE
    assert remote.auth_level == RPC_C_AUTHN_LEVEL_PKT_PRIVACY
    assert settings["authLevel"] == RPC_C_AUTHN_LEVEL_PKT_PRIVACY
    assert settings["address"] == "192.0.2.50"
    assert connection.disconnected


def test_hresult_access_denied_overrides_success_disposition(monkeypatch):
    result, _, _, connection, _ = _worker(monkeypatch, code=3, hresult=0x80070005)
    assert result["disposition"] is None
    assert "0x80070005" in result["errors"][0]
    assert connection.disconnected


def test_worker_never_echoes_exception_text(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError(f"DCOM rejected credentials {SECRET}")

    monkeypatch.setattr(WireDce, "call", fail)
    result, _, _, connection, _ = _worker(monkeypatch)
    assert result["disposition"] is None
    assert SECRET not in json.dumps(result)
    assert "RuntimeError" in result["errors"][0]
    assert connection.disconnected


def test_hash_authentication_uses_hash_fields_not_password(monkeypatch):
    _, _, _, _, settings = _worker(
        monkeypatch, username="operator@example.test", method="ntlm_hash", secret="LM:NT"
    )
    assert settings["password"] == ""
    assert settings["lmhash"] == "LM"
    assert settings["nthash"] == "NT"
    assert settings["domain"] == ""


def test_invalid_worker_id_cannot_reach_dcom(monkeypatch):
    _, dce, _, connection, settings = _worker(monkeypatch, request_id=0x100000000)
    assert settings == {}
    assert connection.activated is None
    assert dce.calls == []
