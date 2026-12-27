"""Exercise the live descriptor path through the driver, worker and RPC codec."""

import json
import subprocess
from dataclasses import replace

import pytest
from impacket.dcerpc.v5.dtypes import NULL
from test_ca_security_equivalence import reorder
from test_ca_template_transport import SequenceDce
from test_cert_admin import FakeConnection, FakeInterface
from test_exploit_esc7 import BASE_VALUES, _ca_ace, _ca_security, _context, _rollback_context
from test_principal_resolver import DOMAIN_ADMINS_SID, PrincipalDirectory

from ce2t.analysis.ca_policy_access import ca_service_access
from ce2t.application.exploit.esc7 import ExploitEsc7Service
from ce2t.application.exploit.rollback import RollbackService
from ce2t.codecs.ca_security import grant_officer
from ce2t.exceptions import TransportError
from ce2t.models.constants import CA_ACCESS_OFFICER
from ce2t.transport.ca import csra_worker, security_worker
from ce2t.transport.ca.security import CASecurityTarget, CASecurityTransport
from ce2t.transport.interfaces import RawDirectoryEntry

SID = "S-1-5-21-111-222-333-1114"
ORIGINAL = _ca_security([
    _ca_ace(DOMAIN_ADMINS_SID, 3),
    _ca_ace(SID, 0x00000101),
])


class UngroupedDirectory(PrincipalDirectory):
    def search(self, base, ldap_filter, attributes, **kwargs):
        if attributes == ["tokenGroups"]:
            return [RawDirectoryEntry(base, {}, {"tokenGroups": []})]
        return super().search(base, ldap_filter, attributes, **kwargs)


def security_reply(data=None, *, error=0):
    response = (
        csra_worker.GetCASecurityResponse() if data is not None
        else csra_worker.SetCASecurityResponse()
    )
    response["ORPCthat"]["extensions"] = NULL
    response["ErrorCode"] = error
    if data is not None:
        response["pctbSD"]["cb"] = len(data)
        response["pctbSD"]["pb"] = data
    return response.getData()


def bridge(monkeypatch, responses):
    dce = SequenceDce(responses)
    monkeypatch.setattr(
        security_worker, "DCOMConnection",
        lambda *args, **kwargs: FakeConnection(FakeInterface(dce)),
    )
    monkeypatch.setattr(security_worker, "IRemUnknown", lambda remote: remote)
    payloads = []

    def run(argv, **kwargs):
        payload = json.loads(kwargs["input"])
        payloads.append(payload)
        result = security_worker.security_operation(payload)
        return subprocess.CompletedProcess(argv, 0, json.dumps(result), "")

    monkeypatch.setattr("ce2t.transport.ca.security.subprocess.run", run)
    return dce, payloads


def test_read_returns_exact_rpc_descriptor_without_comparing_or_writing(tmp_path, monkeypatch):
    dce, payloads = bridge(monkeypatch, [security_reply(ORIGINAL)])

    def unexpected_comparison(*args):
        pytest.fail("A read must not invoke same_security")

    monkeypatch.setattr(security_worker, "same_security", unexpected_comparison)
    context = _context(tmp_path, dict(BASE_VALUES))
    try:
        actual = CASecurityTransport().read(
            CASecurityTarget("example.test", "TEST-CA", "ca01.example.test"),
            context.credentials,
        )
        assert actual == ORIGINAL
        assert ca_service_access(actual, frozenset({SID}), CA_ACCESS_OFFICER) is False
        assert [call[0] for call in dce.calls] == [36]
        assert [payload["operation"] for payload in payloads] == ["read"]
    finally:
        context.workspace.close()


@pytest.mark.parametrize("foreign_change", [False, True])
def test_manage_ca_only_grants_verifies_and_rolls_back_through_worker(
    tmp_path, monkeypatch, foreign_change,
):
    granted = grant_officer(ORIGINAL, SID)
    observed = reorder(granted)
    foreign = grant_officer(observed, "S-1-5-21-111-222-333-9999")
    responses = [
        security_reply(ORIGINAL),  # service read
        security_reply(ORIGINAL), security_reply(), security_reply(observed),
        security_reply(foreign if foreign_change else observed),  # rollback check
    ]
    if not foreign_change:
        responses += [
            security_reply(observed), security_reply(), security_reply(reorder(ORIGINAL)),
        ]
    dce, payloads = bridge(monkeypatch, responses)
    directory = UngroupedDirectory()
    directory.sid = SID
    directory.username = "svc-pki@example.test"
    progress = []
    context = _context(tmp_path, dict(BASE_VALUES))
    context = replace(
        context, directory=directory, username=directory.username, progress=progress.append,
        credentials=replace(context.credentials, username=directory.username),
    )
    try:
        result = ExploitEsc7Service().run(context)
        assert result.status == "ok"
        assert "already holds" not in " ".join(result.messages)
        assert any("Applying GRANT_OFFICER" in line for line in progress)
        record, = context.workspace.open_ca_modifications()
        assert record.actor_sid == SID
        assert record.original == ORIGINAL
        assert record.applied == granted
        assert record.applied != observed
        assert record.state == "applied"
        result = RollbackService().run(_rollback_context(context, "false"))
        if foreign_change:
            assert result.status == "error"
            assert "changed since the recorded write; rollback blocked" in " ".join(result.messages)
            assert context.workspace.open_ca_modifications()[0].state == "restore_failed"
            assert [call[0] for call in dce.calls] == [36, 36, 37, 36, 36]
        else:
            assert result.status == "ok"
            assert "Original CA security verified" in " ".join(result.messages)
            assert context.workspace.open_ca_modifications() == ()
            assert [call[0] for call in dce.calls] == [36, 36, 37, 36, 36, 36, 37, 36]
            assert [p["operation"] for p in payloads] == ["read", "write", "read", "write"]
        writes = [csra_worker.SetCASecurity(data) for op, data, _ in dce.calls if op == 37]
        assert csra_worker._blob(writes[0]["pctbSD"]) == granted
        if not foreign_change:
            assert csra_worker._blob(writes[1]["pctbSD"]) == ORIGINAL
    finally:
        context.workspace.close()


def test_denied_rpc_read_is_an_error_not_a_substitute_descriptor(tmp_path, monkeypatch):
    dce, _ = bridge(monkeypatch, [security_reply(ORIGINAL, error=0x80070005)])
    context = _context(tmp_path, dict(BASE_VALUES))
    try:
        with pytest.raises(TransportError, match="0x80070005"):
            ExploitEsc7Service().run(context)
        assert [call[0] for call in dce.calls] == [36]
        assert context.workspace.open_ca_modifications() == ()
    finally:
        context.workspace.close()
