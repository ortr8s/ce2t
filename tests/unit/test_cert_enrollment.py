from __future__ import annotations

import json
import subprocess

import pytest

from ce2t.models.certificate import Disposition
from ce2t.transport import icpr_worker
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.cert_enrollment import CertificateEnroller

SECRET = "do-not-leak"


def _request(monkeypatch, run) -> object:
    monkeypatch.setattr("ce2t.transport.cert_enrollment.subprocess.run", run)
    return CertificateEnroller().request(
        ca_name="TEST-CA",
        ca_host="ca01.example.test",
        address="",
        template="ESC1",
        csr=b"\x30\x00",
        domain="example.test",
        credentials=CredentialMaterial("operator", SECRET),
    )


def _completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr="")


def test_driver_passes_the_secret_on_stdin_only_and_parses_the_outcome(monkeypatch) -> None:
    seen = {}

    def run(argv, **kwargs):
        seen["argv"], seen["input"] = argv, kwargs["input"]
        return _completed(
            json.dumps(
                {"disposition": "issued", "request_id": 9, "message": "Issued",
                 "certificate": "3001", "errors": []}
            )
        )

    outcome = _request(monkeypatch, run)

    assert outcome.disposition is Disposition.ISSUED
    assert outcome.certificate == b"\x30\x01"
    assert outcome.request_id == 9
    assert SECRET not in " ".join(seen["argv"])
    assert json.loads(seen["input"])["address"] == "ca01.example.test"
    assert SECRET not in repr(outcome)


@pytest.mark.parametrize(
    ("run", "error"),
    [
        (lambda argv, **kw: _completed("", returncode=1), "worker failed"),
        (lambda argv, **kw: _completed("not json"), "malformed"),
        (lambda argv, **kw: _completed('["a list"]'), "malformed"),
        (lambda argv, **kw: _completed('{"disposition": "bogus"}'), "malformed"),
    ],
)
def test_driver_reports_worker_failures_without_details(monkeypatch, run, error) -> None:
    outcome = _request(monkeypatch, run)

    assert outcome.disposition is Disposition.FAILED
    assert error in outcome.errors[0]


def test_driver_reports_a_timeout(monkeypatch) -> None:
    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    outcome = _request(monkeypatch, run)

    assert outcome.disposition is Disposition.FAILED
    assert outcome.errors == ("Certificate enrollment timed out",)


class FakeDce:
    def __init__(self, response=None, error: Exception | None = None) -> None:
        self.response, self.error = response, error
        self.disconnected = False

    def connect(self) -> None:
        pass

    def bind(self, uuid) -> None:
        pass

    def request(self, request):
        if self.error is not None:
            raise self.error
        return self.response

    def disconnect(self) -> None:
        self.disconnected = True


def _bytes(data: bytes) -> list[bytes]:
    return [bytes((value,)) for value in data]


def _worker(monkeypatch, dce: FakeDce) -> dict:
    monkeypatch.setattr(icpr_worker, "smb_rpc", lambda payload, pipe: (None, dce))
    return icpr_worker.request_certificate(
        {"ca_name": "TEST-CA", "template": "ESC1", "upn": "", "csr": "3000", "secret": SECRET}
    )


@pytest.mark.parametrize(
    ("code", "disposition"),
    [(3, Disposition.ISSUED), (2, Disposition.DENIED), (5, Disposition.PENDING),
     (1, Disposition.FAILED), (99, Disposition.FAILED)],
)
def test_worker_maps_ca_dispositions(monkeypatch, code: int, disposition) -> None:
    dce = FakeDce(
        {
            "pdwDisposition": code,
            "pdwRequestId": 9,
            "pctbEncodedCert": {"pb": _bytes(b"\x30\x01") if code == 3 else []},
            "pctbDispositionMessage": {"pb": _bytes("Policy says\x00".encode("utf-16le"))},
        }
    )

    result = _worker(monkeypatch, dce)

    assert result["disposition"] == disposition.value
    assert result["request_id"] == 9
    assert result["message"] == "Policy says"
    assert result["certificate"] == ("3001" if code == 3 else None)
    assert dce.disconnected


def test_worker_never_echoes_the_exception_text(monkeypatch) -> None:
    dce = FakeDce(error=RuntimeError(f"bind failed for operator:{SECRET}"))

    result = _worker(monkeypatch, dce)

    assert result["disposition"] == Disposition.FAILED.value
    assert result["errors"] == ["Certificate enrollment unavailable (RuntimeError)"]
    assert SECRET not in json.dumps(result)
    assert dce.disconnected


def test_driver_runs_the_worker_of_the_chosen_protocol(monkeypatch) -> None:
    seen = {}

    def run(argv, **kwargs):
        seen["argv"] = argv
        return _completed('{"disposition": "denied"}')

    monkeypatch.setattr("ce2t.transport.cert_enrollment.subprocess.run", run)
    CertificateEnroller().request(
        ca_name="TEST-CA", ca_host="ca01.example.test", address="", template="ESC1",
        csr=b"\x30\x00", domain="example.test", credentials=CredentialMaterial("op", SECRET),
        protocol="wcce",
    )

    assert seen["argv"][-1] == "ce2t.transport.wcce_worker"


class FakeRemote:
    def __init__(self, response=None, error: Exception | None = None) -> None:
        self.response, self.error = response, error
        self.sent: list = []

    def get_cinstance(self):
        return self

    def set_auth_level(self, level) -> None:
        pass

    def get_iPid(self) -> str:
        return "ipid"

    def request(self, request, iid, ipid):
        self.sent.append((request, iid))
        if self.error is not None:
            raise self.error
        return self.response


class FakeConnection:
    def __init__(self, remote: FakeRemote) -> None:
        self.remote = remote
        self.disconnected = False

    def CoCreateInstanceEx(self, clsid, iid):  # noqa: N802 - impacket's name
        return self.remote

    def disconnect(self) -> None:
        self.disconnected = True


def _wcce(monkeypatch, remote: FakeRemote, **payload) -> tuple[dict, FakeConnection]:
    from ce2t.transport import wcce_worker

    connection = FakeConnection(remote)
    monkeypatch.setattr(wcce_worker, "DCOMConnection", lambda address, **kw: connection)
    result = wcce_worker.request_certificate(
        {"address": "ca01.example.test", "ca_name": "TEST-CA", "template": "ESC1", "upn": "",
         "csr": "3000", "domain": "example.test", "username": "operator", "secret": SECRET,
         "method": "password", **payload}
    )
    return result, connection


def test_wcce_worker_sends_attributes_as_a_string_and_maps_the_reply(monkeypatch) -> None:
    from impacket.dcerpc.v5.ndr import NULL

    from ce2t.transport import wcce_worker

    reply = wcce_worker.RequestResponse()
    reply["ORPCthat"]["flags"] = 0
    reply["ORPCthat"]["extensions"] = NULL
    reply["pdwRequestId"], reply["pdwDisposition"], reply["ErrorCode"] = 9, 3, 0
    for name, data in (
        ("pctbCertChain", b""),
        ("pctbEncodedCert", b"\x30\x01"),
        ("pctbDispositionMessage", "Issued\x00".encode("utf-16le")),
    ):
        reply[name]["cb"], reply[name]["pb"] = len(data), data
    # Round-trip through NDR so the reply layout itself is exercised.
    remote = FakeRemote(wcce_worker.RequestResponse(reply.getData()))

    result, connection = _wcce(monkeypatch, remote, upn="administrator@example.test")

    request, iid = remote.sent[0]
    assert iid == wcce_worker.REQUEST_INTERFACE
    assert request["pwszAttributes"] == (
        "CertificateTemplate:ESC1\nsan:upn=administrator@example.test\0"
    )
    assert request["pwszAuthority"] == "TEST-CA\0"
    assert result == {"disposition": "issued", "request_id": 9, "message": "Issued",
                      "certificate": "3001", "errors": []}
    assert connection.disconnected


def test_wcce_worker_never_echoes_the_exception_text(monkeypatch) -> None:
    remote = FakeRemote(error=RuntimeError(f"activation failed for operator:{SECRET}"))

    result, connection = _wcce(monkeypatch, remote)

    assert result["disposition"] == Disposition.FAILED.value
    assert result["errors"] == ["Certificate enrollment unavailable (RuntimeError)"]
    assert SECRET not in json.dumps(result)
    assert connection.disconnected
