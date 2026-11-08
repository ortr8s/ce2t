from __future__ import annotations

from dataclasses import replace

import pytest
from test_cert_modules import _context

from ce2t.application.cert_resubmit import CertResubmitService
from ce2t.application.runtime_context import RuntimeContext
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError
from ce2t.models.certificate import ResubmitOutcome


class FakeAdministrator:
    def __init__(self, outcome: ResubmitOutcome | None = None) -> None:
        self.outcome = outcome or ResubmitOutcome(disposition=3)
        self.calls: list[dict] = []

    def resubmit(self, **kwargs) -> ResubmitOutcome:
        self.calls.append(kwargs)
        return self.outcome


@pytest.mark.parametrize("dry_run", [None, "", "true"])
def test_dry_run_never_contacts_the_ca(tmp_path, dry_run):
    administrator = FakeAdministrator()
    values = {"CA": "TEST-CA", "REQUEST_ID": "7"}
    if dry_run is not None:
        values["DRY_RUN"] = dry_run
    context = _context(tmp_path, values)
    try:
        result = CertResubmitService(administrator).run(context)
    finally:
        context.workspace.close()

    assert result.status == "dry-run"
    assert administrator.calls == []
    assert "ManageCertificates" in " ".join(result.messages)
    assert "ManageCA" in " ".join(result.messages)
    assert "request 7 on TEST-CA" in " ".join(result.messages)


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"REQUEST_ID": "0"}, "REQUEST_ID"),
        ({"REQUEST_ID": "-1"}, "REQUEST_ID"),
        ({"REQUEST_ID": "4294967296"}, "REQUEST_ID"),
        ({"REQUEST_ID": "1.5"}, "REQUEST_ID"),
        ({"REQUEST_ID": ""}, "REQUEST_ID"),
        ({"CA": "OTHER-CA"}, "not in the workspace"),
        ({"DRY_RUN": "perhaps"}, "DRY_RUN"),
    ],
)
def test_invalid_options_never_submit(tmp_path, overrides, error):
    administrator = FakeAdministrator()
    context = _context(tmp_path, {
        "CA": "TEST-CA", "REQUEST_ID": "7", "DRY_RUN": "false", **overrides,
    })
    try:
        with pytest.raises(ConfigurationError, match=error):
            CertResubmitService(administrator).run(context)
    finally:
        context.workspace.close()
    assert administrator.calls == []


def test_missing_credentials_never_submit(tmp_path):
    administrator = FakeAdministrator()
    context = replace(_context(tmp_path, {}), credentials=None)
    try:
        with pytest.raises(ConfigurationError, match="connected credentials"):
            CertResubmitService(administrator).run(context)
    finally:
        context.workspace.close()
    assert administrator.calls == []


def test_real_run_uses_connected_credentials_and_matching_ca_override(tmp_path):
    administrator = FakeAdministrator()
    context = _context(
        tmp_path, {"CA": "test-ca", "REQUEST_ID": "4294967295", "DRY_RUN": "false"},
        ca_server="other.example.test,CA01.example.test",
        ca_address="192.0.2.80,192.0.2.50",
    )
    try:
        result = CertResubmitService(administrator).run(context)
        assert administrator.calls == [{
            "ca_name": "TEST-CA", "ca_host": "ca01.example.test", "address": "192.0.2.50",
            "request_id": 4294967295, "domain": "example.test",
            "credentials": context.credentials,
        }]
    finally:
        context.workspace.close()

    assert result.status == "ok"
    assert result.artifacts == ()
    assert "cert/retrieve" in " ".join(result.messages)
    assert "does not revoke" in " ".join(result.messages)


@pytest.mark.parametrize(
    ("code", "status", "detail"),
    [
        (5, "pending", "left the request pending"),
        (2, "error", "denied"),
        (0x80094003, "error", "lacks ManageCA"),
        (0x80094004, "error", "not found"),
        (0x80070005, "error", "Access denied"),
        (0x80094800, "error", "0x80094800"),
        (0, "error", "did not confirm issuance"),
    ],
)
def test_nonissued_dispositions_do_not_report_success(tmp_path, code, status, detail):
    administrator = FakeAdministrator(ResubmitOutcome(disposition=code))
    context = _context(tmp_path, {"CA": "TEST-CA", "REQUEST_ID": "7", "DRY_RUN": "false"})
    try:
        result = CertResubmitService(administrator).run(context)
    finally:
        context.workspace.close()

    assert result.status == status
    assert detail in " ".join(result.messages)
    assert len(administrator.calls) == 1


def test_timeout_does_not_retry_or_claim_the_request_was_rejected(tmp_path):
    administrator = FakeAdministrator(ResubmitOutcome(errors=("ResubmitRequest timed out",)))
    context = _context(tmp_path, {"CA": "TEST-CA", "REQUEST_ID": "7", "DRY_RUN": "false"})
    try:
        result = CertResubmitService(administrator).run(context)
    finally:
        context.workspace.close()

    assert result.status == "error"
    assert "may already have been processed" in " ".join(result.messages)
    assert "before resubmitting again" in " ".join(result.messages)
    assert len(administrator.calls) == 1


def test_module_is_available_and_shell_accepts_its_options(tmp_path):
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    try:
        module = context.select_module("cert/resubmit")
        assert module.validate({}) == ["CA", "REQUEST_ID"]
        context.set_option("CA", "TEST-CA")
        context.set_option("REQUEST_ID", "7")
        defaults = {option.name: option.default for option in module.options}
        assert defaults["DRY_RUN"] == "true"
        context.set_option("DRY_RUN", "false")
        assert module.validate(context.module_values) == []
        assert context.module_values["DRY_RUN"] == "false"
    finally:
        context.close()
