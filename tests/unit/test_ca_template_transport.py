import json
import subprocess

import pytest
from impacket.dcerpc.v5.dtypes import NULL
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY
from test_ca_publication import ORIGINAL, PUBLISHED
from test_cert_admin import FakeConnection, FakeInterface, WireDce

from ce2t.codecs.ca_templates import encode_templates, parse_templates
from ce2t.exceptions import TransportError
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca import csra_worker as ca_csra
from ce2t.transport.ca import security_worker as ca_security_worker
from ce2t.transport.ca.security import CASecurityTarget, CASecurityTransport


class SequenceDce(WireDce):
    def __init__(self, responses):
        super().__init__(b"")
        self.responses = iter(responses)

    def recv(self):
        return next(self.responses)


def reply(data=None, error=0):
    response = (
        ca_csra.GetCAPropertyResponse() if data is not None else ca_csra.SetCAPropertyResponse()
    )
    response["ORPCthat"]["extensions"] = NULL
    response["ErrorCode"] = error
    if data is not None:
        response["pctbPropertyValue"]["cb"] = len(data)
        response["pctbPropertyValue"]["pb"] = data
    return response.getData()


def worker(monkeypatch, responses, **options):
    dce = SequenceDce(responses)
    remote = FakeInterface(dce)
    connection = FakeConnection(remote)
    settings = {}

    def connect(address, **kwargs):
        settings.update(address=address, **kwargs)
        return connection

    monkeypatch.setattr(ca_security_worker, "DCOMConnection", connect)
    monkeypatch.setattr(ca_security_worker, "IRemUnknown", lambda obj: obj)
    result = ca_security_worker.security_operation({
        "operation": "write", "property": "templates", "address": "192.0.2.50",
        "ca_name": "TEST-CA", "domain": "example.test", "username": "operator",
        "secret": "secret", "method": "password", "expected": ORIGINAL.hex(),
        "security": PUBLISHED.hex(), **options,
    })
    assert connection.disconnected
    assert settings["authLevel"] == RPC_C_AUTHN_LEVEL_PKT_PRIVACY
    assert connection.activated == (ca_csra.ADMIN_CLASS, ca_csra.ADMIN_INTERFACE)
    return result, dce


def test_real_ndr_serialization_of_get_set_get(monkeypatch):
    reordered = encode_templates(tuple(reversed(parse_templates(PUBLISHED))))
    result, dce = worker(monkeypatch, [reply(ORIGINAL), reply(), reply(reordered)])
    assert result == {"security": reordered.hex(), "error": ""}
    assert [call[0] for call in dce.calls] == [32, 33, 32]
    for opnum, data, _ in dce.calls:
        request = (ca_csra.GetCAProperty if opnum == 32 else ca_csra.SetCAProperty)(data)
        assert request["pwszAuthority"] == "TEST-CA\0"
        assert (request["PropId"], request["PropIndex"], request["PropType"]) == (0x1D, 0, 4)
        if opnum == 33:
            assert ca_csra._blob(request["pctbPropertyValue"]) == PUBLISHED


def test_worker_blocks_conflict_before_set(monkeypatch):
    result, dce = worker(monkeypatch, [reply(PUBLISHED)])
    assert result["security"] is None and "write blocked" in result["error"]
    assert [call[0] for call in dce.calls] == [32]


def test_worker_preserves_hresult_on_set_denial(monkeypatch):
    result, dce = worker(monkeypatch, [reply(ORIGINAL), reply(error=0x80070005)])
    assert "0x80070005" in result["error"]
    assert [call[0] for call in dce.calls] == [32, 33]


def test_worker_rejects_readback_mismatch(monkeypatch):
    result, dce = worker(monkeypatch, [reply(ORIGINAL), reply(), reply(ORIGINAL)])
    assert "read-back mismatch" in result["error"]
    assert [call[0] for call in dce.calls] == [32, 33, 32]


def test_worker_reads_templates_without_writes(monkeypatch):
    result, dce = worker(monkeypatch, [reply(ORIGINAL)], operation="read")
    assert result["security"] == ORIGINAL.hex()
    assert [call[0] for call in dce.calls] == [32]


def test_worker_rejects_malformed_list_before_set(monkeypatch):
    result, dce = worker(monkeypatch, [reply(b"bad")])
    assert result["security"] is None and result["error"]
    assert [call[0] for call in dce.calls] == [32]


TARGET = CASecurityTarget("example.test", "TEST-CA", "ca.example.test", "192.0.2.50")
CREDENTIALS = CredentialMaterial("operator", "never-expose-this")


def test_driver_passes_property_and_credentials_over_stdin(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, json.dumps({
            "security": PUBLISHED.hex(), "error": "",
        }), "")

    monkeypatch.setattr("ce2t.transport.ca.security.subprocess.run", run)
    actual = CASecurityTransport().write_templates(
        TARGET, CREDENTIALS, expected=ORIGINAL, templates=PUBLISHED,
    )
    assert actual == PUBLISHED and len(calls) == 1
    argv, kwargs = calls[0]
    payload = json.loads(kwargs["input"])
    assert payload["property"] == "templates" and payload["operation"] == "write"
    assert payload["address"] == TARGET.address
    assert payload["secret"] == CREDENTIALS.secret
    assert CREDENTIALS.secret not in " ".join(argv)
    assert kwargs["timeout"] == 60


@pytest.mark.parametrize("failure", ["timeout", "exit", "invalid-json", "invalid-list"])
def test_driver_errors_are_redacted_and_writes_not_retried(monkeypatch, failure):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, 60, output=CREDENTIALS.secret)
        if failure == "exit":
            return subprocess.CompletedProcess(argv, 1, CREDENTIALS.secret, CREDENTIALS.secret)
        output = CREDENTIALS.secret if failure == "invalid-json" else json.dumps({
            "security": b"bad".hex(), "error": "",
        })
        return subprocess.CompletedProcess(argv, 0, output, CREDENTIALS.secret)

    monkeypatch.setattr("ce2t.transport.ca.security.subprocess.run", run)
    with pytest.raises(TransportError) as error:
        CASecurityTransport().write_templates(
            TARGET, CREDENTIALS, expected=ORIGINAL, templates=PUBLISHED,
        )
    assert len(calls) == 1
    assert CREDENTIALS.secret not in str(error.value)
