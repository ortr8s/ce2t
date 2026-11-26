from __future__ import annotations

import stat
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import snapshot_factory
from test_certificate_codec import self_sign
from test_pkcs7_codec import inner_request

from ce2t.application.cert.auth import CertAuthService
from ce2t.application.cert.request import CertRequestService
from ce2t.application.contract import ModuleRunContext
from ce2t.codecs.certificate import (
    build_pfx,
    build_request,
    issued_application_policies,
    load_pfx,
    load_private_key_pem,
)
from ce2t.exceptions import ConfigurationError
from ce2t.models.certificate import (
    Disposition,
    EnrollmentOutcome,
    PkinitResult,
)
from ce2t.models.constants import (
    APPLICATION_POLICY_EXTENSION_OID,
    CLIENT_AUTH_OID,
    CT_FLAG_SUBJECT_ALT_REQUIRE_UPN,
    DEFAULT_RSA_KEY_SIZE,
    PKINIT_CLIENT_AUTH_OID,
)
from ce2t.transport.auth import ConnectionSettings, CredentialMaterial
from ce2t.transport.cert_auth import SchannelSession
from ce2t.transport.interfaces import RawDirectoryEntry
from ce2t.workspace.store import WorkspaceStore

SETTINGS = ConnectionSettings(
    dc_ip="192.0.2.10", dc_host_name="dc.example.test", domain="example.test"
)


class FakeEnroller:
    """Signs the request it is given, so the issued certificate matches the service's key."""

    def __init__(self, outcome: EnrollmentOutcome, drop_oids: tuple[str, ...] = ()) -> None:
        self.outcome = outcome
        self.drop_oids = drop_oids
        self.calls: list[dict] = []

    def request(self, **kwargs) -> EnrollmentOutcome:
        self.calls.append(kwargs)
        if self.outcome.disposition is not Disposition.ISSUED:
            return self.outcome
        # An on-behalf-of request arrives wrapped in CMC, which the CA unwraps to enroll.
        request = inner_request(kwargs["csr"]) or kwargs["csr"]
        return replace(
            self.outcome, certificate=self_sign(request, drop_oids=self.drop_oids)
        )


def _context(tmp_path: Path, values: dict[str, str], **kwargs) -> ModuleRunContext:
    workspace = WorkspaceStore(tmp_path / "ws").open("lab")
    workspace.save_assessment(snapshot_factory(), [], "scan/all")
    return ModuleRunContext(
        directory=None,
        domain="example.test",
        username="operator@example.test",
        workspace=workspace,
        values=values,
        connection=SETTINGS,
        credentials=CredentialMaterial("operator@example.test", "secret"),
        **kwargs,
    )


def _issuing_enroller() -> FakeEnroller:
    """A FakeEnroller that issues, for tests that only care about the issued-path outcome."""
    return FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=42))


@pytest.mark.parametrize("encrypt", [None, "false", "true"])
def test_issued_certificate_is_written_as_a_private_pfx(tmp_path: Path, encrypt) -> None:
    output = tmp_path / "loot.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=42))
    context = _context(
        tmp_path,
        {"CA": "test-ca", "TEMPLATE": "ESC1", "UPN": "administrator@example.test",
         "OUTPUT": str(output), **({"ENCRYPT_PFX": encrypt} if encrypt is not None else {})},
        pfx_password="pass",
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    password = "pass" if encrypt == "true" else ""
    assert load_pfx(output.read_bytes(), password)[0].startswith(b"-----BEGIN CERTIFICATE-----")
    if encrypt == "true":
        with pytest.raises(ValueError):
            load_pfx(output.read_bytes(), "")
    assert result.artifacts[0].kind == "PFX"
    assert "administrator@example.test" in " ".join(result.messages)
    assert "until" in " ".join(result.messages)
    assert enroller.calls[0]["ca_name"] == "TEST-CA"
    assert enroller.calls[0]["upn"] == "administrator@example.test"


@pytest.mark.parametrize("disposition", [Disposition.DENIED, Disposition.PENDING])
def test_unissued_request_keeps_the_key_and_names_the_retrieval(
    tmp_path: Path, disposition
) -> None:
    output = tmp_path / "loot.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=disposition, request_id=7))
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output)}
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    key_path = tmp_path / "loot.pfx.key.pem"
    assert result.status == "pending"
    assert disposition.value in " ".join(result.messages)
    assert not output.exists()
    # The CA holds request 7; only this key can turn it into a usable certificate.
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert load_private_key_pem(key_path.read_bytes()).key_size == DEFAULT_RSA_KEY_SIZE
    assert result.artifacts[0].kind == "KEY"
    assert "cert/retrieve" in " ".join(result.messages)
    assert "REQUEST_ID=7" in " ".join(result.messages)


def test_a_failed_request_is_called_a_dead_end_not_a_retrieval(tmp_path: Path) -> None:
    output = tmp_path / "loot.pfx"
    enroller = FakeEnroller(
        EnrollmentOutcome(
            disposition=Disposition.FAILED,
            request_id=59,
            message="Denied by Policy Module",
        )
    )
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output)}
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    key_path = tmp_path / "loot.pfx.key.pem"
    joined = " ".join(result.messages)
    # A policy rejection is terminal: the key is kept, but the request will not be issued,
    # so the run must not offer resubmit or retrieval as if the request could still succeed.
    assert result.status == "error"
    assert key_path.exists()
    assert "rejected by the CA" in joined
    assert "Retrieve it once it is issued" not in joined
    assert "Use cert/resubmit" not in joined
    assert "REQUEST_ID=" not in joined


def test_request_without_a_request_id_keeps_the_key_and_calls_the_state_unknown(
    tmp_path: Path,
) -> None:
    output = tmp_path / "loot.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.FAILED))
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output)}
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    # A timeout returns no request id, so whether the CA recorded one cannot be known here.
    assert result.status == "error"
    assert (tmp_path / "loot.pfx.key.pem").exists()
    assert "unknown" in " ".join(result.messages)
    assert "cert/retrieve" not in " ".join(result.messages)


def test_issued_request_leaves_no_separate_key_file(tmp_path: Path) -> None:
    output = tmp_path / "loot.pfx"
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output)}
    )
    try:
        result = CertRequestService(_issuing_enroller()).run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    # The PFX holds the key, so the transient copy must not stay behind.
    assert not (tmp_path / "loot.pfx.key.pem").exists()


def test_existing_key_is_preserved_and_output_claim_is_removed(tmp_path: Path) -> None:
    output = tmp_path / "loot.pfx"
    key_path = tmp_path / "loot.pfx.key.pem"
    key_path.write_bytes(b"previous request key")
    enroller = _issuing_enroller()
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output)}
    )
    try:
        with pytest.raises(ConfigurationError, match="already exists"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()
    assert key_path.read_bytes() == b"previous request key"


class FailingOutput:
    """Simulate write and buffered-close errors using a real output file."""

    def __init__(self, handle, stage: str) -> None:
        self.handle = handle
        self.stage = stage

    def write(self, data):
        if self.stage == "write":
            raise OSError("disk full")
        return self.handle.write(data)

    def close(self):
        was_closed = self.handle.closed
        self.handle.close()
        if self.stage == "close" and not was_closed:
            raise OSError("disk full on flush")


@pytest.mark.parametrize("stage", ["build", "write", "close", "interrupt"])
def test_failed_pfx_or_interrupted_submission_keeps_the_request_key(
    tmp_path: Path, monkeypatch, stage: str
) -> None:
    from ce2t.application.cert import request as cert_request

    output = tmp_path / "loot.pfx"
    enroller = _issuing_enroller()
    create = cert_request.create_private

    def create_output(path, label="OUTPUT"):
        handle = create(path, label)
        return FailingOutput(handle, stage) if path == output else handle

    def fail_build(*args):
        raise ValueError("certificate cannot be packaged")

    def interrupt(**kwargs):
        enroller.calls.append(kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(cert_request, "create_private", create_output)
    if stage == "build":
        monkeypatch.setattr(cert_request, "build_pfx", fail_build)
    if stage == "interrupt":
        monkeypatch.setattr(enroller, "request", interrupt)
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output)}
    )
    try:
        expected = KeyboardInterrupt if stage == "interrupt" else ConfigurationError
        with pytest.raises(expected):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert not output.exists()
    key_path = tmp_path / "loot.pfx.key.pem"
    key = load_private_key_pem(key_path.read_bytes())
    # Recovery needs the exact submitted key, not merely a parseable key file.
    build_pfx(self_sign(enroller.calls[0]["csr"]), key, "")
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600


def test_request_refuses_a_ca_absent_from_the_workspace(tmp_path: Path) -> None:
    context = _context(
        tmp_path, {"CA": "OTHER-CA", "TEMPLATE": "ESC1", "OUTPUT": str(tmp_path / "x.pfx")}
    )
    try:
        with pytest.raises(ConfigurationError, match="collected: TEST-CA"):
            CertRequestService(FakeEnroller(EnrollmentOutcome(Disposition.ISSUED))).run(context)
    finally:
        context.workspace.close()


def test_request_passes_the_chosen_protocol(tmp_path: Path) -> None:
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(tmp_path / "out.pfx"),
         "PROTOCOL": " WCCE "},
    )
    try:
        CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls[0]["protocol"] == "wcce"


def test_request_refuses_an_unknown_protocol_before_claiming_the_output(tmp_path: Path) -> None:
    output = tmp_path / "out.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output), "PROTOCOL": "http"}
    )
    try:
        with pytest.raises(ConfigurationError, match="PROTOCOL must be one of icpr, wcce"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()


def test_request_applies_the_matching_ca_address_override(tmp_path: Path) -> None:
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(tmp_path / "out.pfx")},
        ca_server="other.example.test,ca01.example.test",
        ca_address="192.0.2.60,192.0.2.50",
    )
    try:
        CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls[0]["address"] == "192.0.2.50"
    assert enroller.calls[0]["ca_host"] == "ca01.example.test"


class FakeSchannel:
    def __init__(
        self,
        *,
        authenticated: bool = True,
        identity: str = "u:EXAMPLE\\administrator",
        errors: tuple[str, ...] = (),
        connection: object = None,
    ) -> None:
        self._session = SchannelSession(
            authenticated=authenticated,
            identity=identity,
            base_dn="DC=example,DC=test",
            connection=connection,
            errors=errors,
        )

    @contextmanager
    def session(self, settings, certificate_pem, key_pem):
        assert certificate_pem.startswith(b"-----BEGIN CERTIFICATE-----")
        assert key_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
        yield self._session


def _script(lines: list[str]):
    """A shell reader that returns queued lines, then signals end of input."""
    pending = iter(lines)

    def read(_prompt: str) -> str:
        try:
            return next(pending)
        except StopIteration:
            raise EOFError from None

    return read


def _pfx(tmp_path: Path, password: str = "") -> Path:
    csr, key = build_request("operator", "administrator@example.test")
    path = tmp_path / "cert.pfx"
    path.write_bytes(build_pfx(self_sign(csr), key, password))
    return path


def test_schannel_launches_an_ldap_shell_as_the_mapped_identity(tmp_path: Path) -> None:
    context = _context(tmp_path, {"PFX": str(_pfx(tmp_path))})
    service = CertAuthService(
        FakeSchannel(connection=object()), shell_reader=_script(["exit"])
    )
    try:
        result = service.run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    assert "u:EXAMPLE\\administrator" in result.messages[0]
    assert "0 change(s)" in result.messages[0]


def test_rejected_certificate_reports_an_error(tmp_path: Path) -> None:
    context = _context(tmp_path, {"PFX": str(_pfx(tmp_path))})
    service = CertAuthService(FakeSchannel(authenticated=False, errors=("rejected",)))
    try:
        result = service.run(context)
    finally:
        context.workspace.close()

    assert result.status == "error"
    assert "rejected" in result.messages[0]


class FakePkinit:
    def __init__(self, result: PkinitResult) -> None:
        self.result = result
        self.calls: list[dict] = []

    def authenticate(
        self, settings, certificate_der, key_der, username, **kwargs
    ) -> PkinitResult:
        assert certificate_der[:1] == b"\x30"  # DER, not PEM
        self.calls.append({"username": username, **kwargs})
        return self.result


def _pkinit_service(result: PkinitResult) -> tuple[CertAuthService, FakePkinit]:
    fake = FakePkinit(result)
    return CertAuthService(FakeSchannel(), fake), fake


def _pkinit_values(tmp_path: Path, **overrides: str) -> dict[str, str]:
    values = {"PFX": str(_pfx(tmp_path)), "METHOD": "pkinit"}
    values.update(overrides)
    return values


def test_pkinit_writes_the_tgt_as_a_private_ccache(tmp_path: Path) -> None:
    ccache = tmp_path / "tgt.ccache"
    service, fake = _pkinit_service(
        PkinitResult(True, identity="administrator@EXAMPLE.TEST", ccache=b"CCACHE-BYTES")
    )
    context = _context(tmp_path, _pkinit_values(tmp_path, OUTPUT=str(ccache)))
    try:
        result = service.run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    assert ccache.read_bytes() == b"CCACHE-BYTES"
    assert stat.S_IMODE(ccache.stat().st_mode) == 0o600
    assert result.artifacts[0].kind == "ccache"
    # The authenticated principal is the certificate's UPN local part, not the operator.
    assert fake.calls[0]["username"] == "administrator"
    assert fake.calls[0]["want_nt_hash"] is False
    # The KDC is reached by address, so PKINIT does not depend on resolving the DC name.
    assert fake.calls[0]["address"] == SETTINGS.dc_ip


def test_pkinit_rejects_invalid_recovery_option_before_authentication(tmp_path: Path) -> None:
    ccache = tmp_path / "tgt.ccache"
    service, fake = _pkinit_service(PkinitResult(True, ccache=b"c", nt_hash="a" * 32))
    context = _context(
        tmp_path,
        _pkinit_values(tmp_path, OUTPUT=str(ccache), RECOVER_NT_HASH="tru"),
    )
    try:
        with pytest.raises(ConfigurationError, match="RECOVER_NT_HASH must be true or false"):
            service.run(context)
    finally:
        context.workspace.close()

    assert fake.calls == []
    assert not ccache.exists()


def test_pkinit_names_the_ccache_after_the_account_by_default(tmp_path: Path) -> None:
    service, _ = _pkinit_service(
        PkinitResult(True, identity="administrator@EXAMPLE.TEST", ccache=b"x")
    )
    context = _context(tmp_path, _pkinit_values(tmp_path))
    try:
        first = service.run(context)
        second = service.run(context)
        directory = context.workspace.directory
    finally:
        context.workspace.close()

    # The PFX fixture names administrator@example.test; a second ticket gets a free name.
    assert first.artifacts[0].path == str(directory / "administrator_example.ccache")
    assert second.artifacts[0].path == str(directory / "administrator_example_2.ccache")
    assert first.artifacts[0].principal == "administrator@EXAMPLE.TEST"


def test_pkinit_does_not_keep_output_when_buffered_close_fails(tmp_path, monkeypatch):
    from ce2t.application.cert import auth as cert_auth

    create = cert_auth.create_private
    handles = []

    class FailedClose:
        def __init__(self, handle):
            self.handle = handle

        def write(self, data):
            return self.handle.write(data)

        def close(self):
            if not self.handle.closed:
                self.handle.close()
                raise OSError("disk full")

    def create_output(path, label):
        handle = create(path, label)
        handles.append(handle)
        return FailedClose(handle)

    monkeypatch.setattr(cert_auth, "create_private", create_output)
    ccache = tmp_path / "tgt.ccache"
    service, _ = _pkinit_service(PkinitResult(True, ccache=b"ticket", nt_hash="a" * 32))
    context = _context(
        tmp_path, _pkinit_values(tmp_path, OUTPUT=str(ccache), RECOVER_NT_HASH="true")
    )
    try:
        with pytest.raises(ConfigurationError, match="could not be written"):
            service.run(context)
    finally:
        context.workspace.close()

    assert all(handle.closed for handle in handles)
    assert not ccache.exists()


def test_pkinit_nt_hash_is_printed_and_written_nowhere(tmp_path: Path) -> None:
    ccache = tmp_path / "tgt.ccache"
    service, fake = _pkinit_service(
        PkinitResult(True, identity="u@EXAMPLE.TEST", ccache=b"c", nt_hash="a" * 32)
    )
    context = _context(
        tmp_path, _pkinit_values(tmp_path, OUTPUT=str(ccache), RECOVER_NT_HASH="true")
    )
    try:
        result = service.run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    assert fake.calls[0]["want_nt_hash"] is True
    assert result.messages[-1] == f"NT hash of u@EXAMPLE.TEST: {'a' * 32}"
    # Only the ticket is a file; the hash exists in the output alone.
    assert [artifact.kind for artifact in result.artifacts] == ["ccache"]
    assert not any(
        b"a" * 32 in item.read_bytes() for item in tmp_path.rglob("*") if item.is_file()
    )


def test_pkinit_keeps_the_tgt_when_only_the_hash_recovery_fails(tmp_path: Path) -> None:
    # The two acts are separately selectable, so a ticket that arrived is not thrown away
    # because the PAC carried no credential buffer.
    ccache = tmp_path / "tgt.ccache"
    service, _ = _pkinit_service(
        PkinitResult(True, identity="u@EXAMPLE.TEST", ccache=b"CCACHE-BYTES", nt_hash="")
    )
    context = _context(
        tmp_path,
        _pkinit_values(tmp_path, OUTPUT=str(ccache), RECOVER_NT_HASH="true"),
    )
    try:
        result = service.run(context)
    finally:
        context.workspace.close()

    assert result.status == "error"
    assert "no NT hash" in result.messages[-1]
    assert ccache.read_bytes() == b"CCACHE-BYTES"
    assert [artifact.kind for artifact in result.artifacts] == ["ccache"]


def test_pkinit_reports_why_the_hash_step_failed(tmp_path: Path) -> None:
    # The worker says which step failed and why; the module surfaces that instead of guessing.
    service, _ = _pkinit_service(
        PkinitResult(
            True,
            identity="u@EXAMPLE.TEST",
            ccache=b"c",
            nt_hash="",
            errors=("UnPAC-the-hash failed: the KDC returned KDC_ERR_ETYPE_NOSUPP",),
        )
    )
    context = _context(
        tmp_path,
        _pkinit_values(
            tmp_path,
            OUTPUT=str(tmp_path / "tgt.ccache"),
            RECOVER_NT_HASH="true",
        ),
    )
    try:
        result = service.run(context)
    finally:
        context.workspace.close()

    assert result.status == "error"
    assert "UnPAC-the-hash failed" in result.messages[-1]
    assert "KDC_ERR_ETYPE_NOSUPP" in result.messages[-1]


def test_pkinit_failure_writes_nothing(tmp_path: Path) -> None:
    ccache = tmp_path / "tgt.ccache"
    service, _ = _pkinit_service(PkinitResult(False, errors=("KDC rejected PKINIT: KDC_ERR_X",)))
    context = _context(tmp_path, _pkinit_values(tmp_path, OUTPUT=str(ccache)))
    try:
        result = service.run(context)
    finally:
        context.workspace.close()

    assert result.status == "error"
    assert "KDC_ERR_X" in result.messages[0]
    assert not ccache.exists()


def test_unknown_method_is_rejected(tmp_path: Path) -> None:
    context = _context(tmp_path, {"PFX": str(_pfx(tmp_path)), "METHOD": "nonsense"})
    try:
        with pytest.raises(ConfigurationError, match="METHOD must be"):
            CertAuthService(FakeSchannel()).run(context)
    finally:
        context.workspace.close()


def test_encrypted_pfx_without_a_passphrase_says_so(tmp_path: Path) -> None:
    context = _context(tmp_path, {"PFX": str(_pfx(tmp_path, "secret"))})
    try:
        with pytest.raises(ConfigurationError, match="set PFX_PASSWORD"):
            CertAuthService(FakeSchannel()).run(context)
    finally:
        context.workspace.close()


def _request_values(output: Path, **overrides: str) -> dict[str, str]:
    return {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output), **overrides}


@pytest.mark.parametrize("kind", ["existing", "symlink", "missing-directory"])
def test_unusable_output_is_refused_before_anything_is_requested(
    tmp_path: Path, kind: str
) -> None:
    output = tmp_path / "loot.pfx"
    if kind == "existing":
        output.write_bytes(b"keep me")
        output.chmod(0o644)
    elif kind == "symlink":
        output.symlink_to(tmp_path / "elsewhere.pfx")
    else:
        output = tmp_path / "missing" / "loot.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(tmp_path, _request_values(output))
    try:
        with pytest.raises(ConfigurationError, match="OUTPUT"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    if kind == "existing":
        assert output.read_bytes() == b"keep me"
        assert stat.S_IMODE(output.stat().st_mode) == 0o644
    if kind == "symlink":
        assert not (tmp_path / "elsewhere.pfx").exists()


@pytest.mark.parametrize("option", ["TEMPLATE", "UPN"])
def test_values_joined_into_request_attributes_must_be_single_line(
    tmp_path: Path, option: str
) -> None:
    output = tmp_path / "loot.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    values = _request_values(output, **{option: "ESC1\nextra:value"})
    context = _context(tmp_path, values)
    try:
        with pytest.raises(ConfigurationError, match=f"{option} must not contain control"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()


def test_failed_write_after_issuance_names_the_issued_request(
    tmp_path: Path, monkeypatch
) -> None:
    class FullDisk:
        def write(self, data: bytes) -> int:
            raise OSError(28, "No space left on device")

        def close(self) -> None:
            pass

    class Sink:
        def write(self, data: bytes) -> int:
            return len(data)

        def flush(self) -> None:
            pass

        def close(self) -> None:
            pass

    # The key is written and flushed before enrolment; only the PFX write, after issuance,
    # hits the full disk, so the run must report that the issued request's PFX is lost.
    monkeypatch.setattr(
        "ce2t.application.cert.request.create_private",
        lambda path, _label="OUTPUT": Sink() if str(path).endswith(".key.pem") else FullDisk(),
    )
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=42))
    context = _context(tmp_path, _request_values(tmp_path / "loot.pfx"))
    try:
        with pytest.raises(ConfigurationError, match="Request 42 was issued"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()


def test_failed_key_write_before_enrolment_requests_nothing(
    tmp_path: Path, monkeypatch
) -> None:
    class FullDisk:
        def write(self, data: bytes) -> int:
            raise OSError(28, "No space left on device")

        def flush(self) -> None:
            raise OSError(28, "No space left on device")

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        "ce2t.application.cert.request.create_private", lambda _path, _label="OUTPUT": FullDisk()
    )
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=42))
    context = _context(tmp_path, _request_values(tmp_path / "loot.pfx"))
    try:
        # The key is written before the CSR is sent, so a disk full there fails the run
        # before the CA records any request.
        with pytest.raises(ConfigurationError, match="request key could not be written"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()
    assert enroller.calls == []


def test_requested_application_policies_are_named_in_the_request(tmp_path: Path) -> None:
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC15", "OUTPUT": str(tmp_path / "out.pfx"),
         "APPLICATION_POLICIES": f"Client Authentication, {PKINIT_CLIENT_AUTH_OID}"},
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    # Display names resolve to their OIDs, in the order they were given.
    assert issued_application_policies(self_sign(enroller.calls[0]["csr"])) == (
        CLIENT_AUTH_OID,
        PKINIT_CLIENT_AUTH_OID,
    )
    assert [message for message in result.messages if "WARNING" in message] == []
    # The whole point of an ESC15 request is whether these survived, so it is said outright.
    assert (
        "The issued certificate carries the requested application policies "
        f"Client Authentication ({CLIENT_AUTH_OID}), "
        f"PKINIT Client Authentication ({PKINIT_CLIENT_AUTH_OID})"
    ) in result.messages


def test_a_ca_that_drops_the_requested_policy_is_reported(tmp_path: Path) -> None:
    enroller = FakeEnroller(
        EnrollmentOutcome(disposition=Disposition.ISSUED),
        drop_oids=(APPLICATION_POLICY_EXTENSION_OID,),
    )
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC15", "OUTPUT": str(tmp_path / "out.pfx"),
         "APPLICATION_POLICIES": "Client Authentication"},
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    # The certificate was still issued, so the run succeeds and keeps the PFX.
    assert result.status == "ok"
    messages = " ".join(result.messages)
    assert "without the requested application policy" in messages
    assert "Client Authentication (1.3.6.1.5.5.7.3.2)" in messages


def test_request_refuses_an_unknown_application_policy(tmp_path: Path) -> None:
    output = tmp_path / "out.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC15", "OUTPUT": str(output),
         "APPLICATION_POLICIES": "Clint Authentication"},
    )
    try:
        with pytest.raises(ConfigurationError, match="neither a dotted OID"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()


AGENT_PASSPHRASE = "agent-pass"


def _agent_pfx(tmp_path: Path) -> Path:
    csr, key = build_request("agent")
    path = tmp_path / "agent.pfx"
    path.write_bytes(build_pfx(self_sign(csr), key, AGENT_PASSPHRASE))
    return path


class _AccountWithoutUpn:
    """A directory whose represented account carries none of the subject attributes."""

    connected = True
    security_summary = "fixture"

    def connect(self) -> None:
        pass

    def close(self) -> None:
        pass

    def search(self, base, ldap_filter, attributes, *, scope="SUBTREE"):
        return [
            RawDirectoryEntry(
                dn="CN=Administrator,CN=Users,DC=example,DC=test",
                attributes={},
                raw_attributes={},
            )
        ]


def test_on_behalf_of_submits_an_agent_signed_request(tmp_path: Path) -> None:
    output = tmp_path / "target.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=11))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "User", "OUTPUT": str(output),
         "ON_BEHALF_OF": "EXAMPLE\\administrator",
         "AGENT_PFX": str(_agent_pfx(tmp_path)), "AGENT_PFX_PASSWORD": AGENT_PASSPHRASE},
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    # What reached the CA is the CMC wrapper, not the bare PKCS#10 the service built.
    assert inner_request(enroller.calls[0]["csr"]) is not None
    assert output.exists()


def test_on_behalf_of_warns_when_the_represented_account_lacks_a_required_attribute(
    tmp_path: Path,
) -> None:
    """The warning is advisory: the CA, not this tool, decides the request."""
    output = tmp_path / "target.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=12))
    snapshot = snapshot_factory()
    snapshot = replace(
        snapshot,
        certificate_templates=(
            replace(snapshot.certificate_templates[0], name_flags=CT_FLAG_SUBJECT_ALT_REQUIRE_UPN),
        ),
    )
    workspace = WorkspaceStore(tmp_path / "ws").open("lab")
    workspace.save_assessment(snapshot, [], "scan/all")
    said: list[str] = []
    context = ModuleRunContext(
        directory=_AccountWithoutUpn(),
        domain="example.test",
        username="operator@example.test",
        workspace=workspace,
        values={"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output),
                "ON_BEHALF_OF": "EXAMPLE\\administrator",
                "AGENT_PFX": str(_agent_pfx(tmp_path)),
                "AGENT_PFX_PASSWORD": AGENT_PASSPHRASE},
        connection=SETTINGS,
        credentials=CredentialMaterial("operator@example.test", "secret"),
        progress=said.append,
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert result.status == "ok"
    warning = next(line for line in said if line.startswith("[WARNING]:"))
    assert "administrator has no userPrincipalName" in warning
    # The warning is said before the request is built, not after the CA answered.
    assert said.index(warning) < next(
        index for index, line in enumerate(said) if line.startswith("Requesting")
    )
    assert enroller.calls


@pytest.mark.parametrize(
    ("values", "error"),
    [
        ({"ON_BEHALF_OF": "EXAMPLE\\administrator"}, "needs AGENT_PFX"),
        ({"AGENT_PFX": "/nonexistent.pfx"}, "only with ON_BEHALF_OF"),
    ],
)
def test_on_behalf_of_and_agent_pfx_are_required_together(
    tmp_path: Path, values: dict, error: str
) -> None:
    output = tmp_path / "out.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "User", "OUTPUT": str(output), **values}
    )
    try:
        with pytest.raises(ConfigurationError, match=error):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()


def test_an_unreadable_agent_pfx_is_refused_before_enrolling(tmp_path: Path) -> None:
    output = tmp_path / "out.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "User", "OUTPUT": str(output),
         "ON_BEHALF_OF": "EXAMPLE\\administrator",
         "AGENT_PFX": str(_agent_pfx(tmp_path)), "AGENT_PFX_PASSWORD": "wrong"},
    )
    try:
        with pytest.raises(ConfigurationError, match="passphrase is wrong"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()


# SID in SAN URI: ESC1/ESC6 + ESC9/ESC16 path -------------------------------------------

import datetime as _dt  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from test_certificate_codec import VICTIM_SID, security_extension_der  # noqa: E402

from ce2t.models.constants import SZOID_NTDS_CA_SECURITY_EXT  # noqa: E402

OTHER_SID = "S-1-5-21-1151514997-1173878538-915083476-1106"
SAN_OID = x509.OID_SUBJECT_ALTERNATIVE_NAME


def _issue(
    csr_der: bytes,
    *,
    extension_sid: str = "",
    extension_der: bytes | None = None,
    drop_san: bool = False,
) -> bytes:
    """Sign the service's own CSR, optionally adding a security extension or dropping the SAN."""
    request = x509.load_der_x509_csr(inner_request(csr_der) or csr_der)
    now = _dt.datetime.now(_dt.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(request.subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(request.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=30))
    )
    for extension in request.extensions:
        if drop_san and extension.oid == SAN_OID:
            continue
        builder = builder.add_extension(extension.value, critical=extension.critical)
    if extension_sid or extension_der is not None:
        content = (
            security_extension_der(extension_sid) if extension_sid else extension_der or b""
        )
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(SZOID_NTDS_CA_SECURITY_EXT), content
            ),
            critical=False,
        )
    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class MappingEnroller:
    """Issues by signing the real CSR, so the reported mapping reflects what was requested."""

    def __init__(
        self,
        *,
        extension_sid: str = "",
        extension_der: bytes | None = None,
        drop_san: bool = False,
    ) -> None:
        self.extension_sid = extension_sid
        self.extension_der = extension_der
        self.drop_san = drop_san
        self.calls: list[dict] = []

    def request(self, **kwargs) -> EnrollmentOutcome:
        self.calls.append(kwargs)
        return EnrollmentOutcome(
            disposition=Disposition.ISSUED,
            request_id=5,
            certificate=_issue(
                kwargs["csr"],
                extension_sid=self.extension_sid,
                extension_der=self.extension_der,
                drop_san=self.drop_san,
            ),
        )


def _sid_values(tmp_path: Path, **overrides: str) -> dict[str, str]:
    values = {
        "CA": "TEST-CA",
        "TEMPLATE": "ESC1",
        "UPN": "victim@example.test",
        "SID": VICTIM_SID,
        "OUTPUT": str(tmp_path / "loot.pfx"),
    }
    values.update(overrides)
    return values


def _run(tmp_path: Path, enroller, values: dict[str, str]):
    context = _context(tmp_path, values)
    try:
        return CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()


def test_sid_is_embedded_in_the_csr_and_reported(tmp_path: Path) -> None:
    enroller = MappingEnroller()
    result = _run(tmp_path, enroller, _sid_values(tmp_path, SAN="csr"))

    joined = " ".join(result.messages)
    assert result.status == "ok"
    assert f"SAN URI carries the requested SID {VICTIM_SID}" in joined
    assert "verify the mapping with cert/auth" in joined
    # ESC1: the SID travels in the CSR, not the request attribute.
    call = enroller.calls[0]
    assert call["sid_uri"] == f"tag:microsoft.com,2022-09-14:sid:{VICTIM_SID}"
    assert call["san_channel"] == "csr"
    csr = x509.load_der_x509_csr(call["csr"])
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == [call["sid_uri"]]


def test_esc6_channel_sends_a_plain_csr_and_the_sid_in_the_attribute(tmp_path: Path) -> None:
    enroller = MappingEnroller(drop_san=True)  # the ESC6 CA builds the SAN from the attribute
    result = _run(tmp_path, enroller, _sid_values(tmp_path, SAN="attribute"))

    call = enroller.calls[0]
    assert call["san_channel"] == "attribute"
    assert call["sid_uri"].endswith(VICTIM_SID)
    # The CSR carries no SAN; the ESC6 CA adds it from the request attribute.
    csr = x509.load_der_x509_csr(call["csr"])
    with pytest.raises(x509.ExtensionNotFound):
        csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert "[WARNING]: requested SID" in " ".join(result.messages)
    assert "carries no such URI" in " ".join(result.messages)


def test_a_dropped_sid_uri_is_reported_not_assumed(tmp_path: Path) -> None:
    enroller = MappingEnroller(drop_san=True)
    result = _run(tmp_path, enroller, _sid_values(tmp_path, SAN="csr"))

    joined = " ".join(result.messages)
    assert "carries no such URI" in joined
    assert "supplied-SAN path is not in effect" in joined


def test_a_security_extension_conflict_is_flagged(tmp_path: Path) -> None:
    # The CA stamped a different SID into the security extension, which the KDC honours.
    enroller = MappingEnroller(extension_sid=OTHER_SID)
    result = _run(tmp_path, enroller, _sid_values(tmp_path, SAN="csr"))

    joined = " ".join(result.messages)
    assert (
        f"szOID_NTDS_CA_SECURITY_EXT ({SZOID_NTDS_CA_SECURITY_EXT}) with SID {OTHER_SID}"
        in joined
    )
    assert "conflicts with the SAN URI SID" in joined
    assert "does not override" in joined
    # The certificate maps by UPN to the victim, whose SID the extension contradicts, so
    # the KDC rejects it rather than mapping to the enrolling account.
    assert "KDC_ERR_CERTIFICATE_MISMATCH" in joined


def test_an_unreadable_security_extension_keeps_the_pfx_and_is_reported(
    tmp_path: Path,
) -> None:
    """Diagnostics run after the key is saved, so a certificate it cannot read costs nothing."""
    enroller = MappingEnroller(extension_der=b"\x30\x06\x06\x01")
    result = _run(tmp_path, enroller, _sid_values(tmp_path, SAN="csr"))

    joined = " ".join(result.messages)
    assert result.status == "ok"
    assert (tmp_path / "loot.pfx").exists()
    assert "no SID could be read from it" in joined
    assert "verify the mapping with cert/auth" in joined


def test_an_invalid_sid_is_refused_before_enrolling(tmp_path: Path) -> None:
    enroller = MappingEnroller()
    context = _context(tmp_path, _sid_values(tmp_path, SID="S-1-5-not-a-sid"))
    try:
        with pytest.raises(ConfigurationError, match="not a SID"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()
    assert enroller.calls == []
    assert not (tmp_path / "loot.pfx").exists()


def test_an_invalid_san_channel_is_refused(tmp_path: Path) -> None:
    enroller = MappingEnroller()
    context = _context(tmp_path, _sid_values(tmp_path, SAN="elsewhere"))
    try:
        with pytest.raises(ConfigurationError, match="SAN must be one of"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()
    assert enroller.calls == []


def test_a_upn_cannot_inject_a_second_san_field(tmp_path: Path) -> None:
    enroller = MappingEnroller()
    values = _sid_values(tmp_path, UPN="victim@example.test&url=tag:evil")
    context = _context(tmp_path, values)
    try:
        with pytest.raises(ConfigurationError, match="must not contain '&'"):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()
    assert enroller.calls == []


def test_a_request_without_a_sid_is_unchanged(tmp_path: Path) -> None:
    enroller = MappingEnroller()
    result = _run(
        tmp_path,
        enroller,
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "UPN": "administrator@example.test",
         "OUTPUT": str(tmp_path / "loot.pfx")},
    )

    joined = " ".join(result.messages)
    assert result.status == "ok"
    assert "SID" not in joined
    assert "SAN URI" not in joined
    call = enroller.calls[0]
    assert call["sid_uri"] == ""
    assert call["san_channel"] == "both"


def _host_certificate(common_name: str, *dns_names: str) -> bytes:
    """A certificate as a computer template issues it: no UPN, the host in the DNS SAN."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(21)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(item) for item in dns_names]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize(
    ("common_name", "dns_names", "principal"),
    [
        # What a relayed domain controller is issued: PKINIT must ask for its machine account.
        ("DC02.lab.com", ("DC02.lab.com",), "DC02$"),
        ("ignored", ("ws01.lab.com", "alias.lab.com"), "ws01$"),
        # Neither a UPN nor a DNS name: the common name is all there is.
        ("legacy-account", (), "legacy-account"),
    ],
)
def test_pkinit_principal_of_a_host_certificate_is_its_machine_account(
    common_name, dns_names, principal
) -> None:
    from ce2t.application.cert.auth import _principal

    assert _principal(_host_certificate(common_name, *dns_names)) == principal


def test_pkinit_principal_prefers_the_upn() -> None:
    from ce2t.application.cert.auth import _principal

    csr, _ = build_request("operator", "administrator@example.test")

    assert _principal(self_sign(csr)) == "administrator"


class PolicyRewritingEnroller(FakeEnroller):
    """A CA that writes its own Application Policies extension value into the certificate."""

    def __init__(self, value: bytes) -> None:
        super().__init__(EnrollmentOutcome(disposition=Disposition.ISSUED))
        self.value = value

    def request(self, **kwargs) -> EnrollmentOutcome:
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        self.calls.append(kwargs)
        request = x509.load_der_x509_csr(kwargs["csr"])
        now = datetime.datetime.now(datetime.UTC)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(request.subject)
            .issuer_name(request.subject)
            .public_key(request.public_key())
            .serial_number(31)
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier(APPLICATION_POLICY_EXTENSION_OID), self.value
                ),
                critical=False,
            )
            .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
        )
        return replace(
            self.outcome, certificate=certificate.public_bytes(serialization.Encoding.DER)
        )


def _policy_request(tmp_path: Path, enroller, policies: str):
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC15", "OUTPUT": str(tmp_path / "out.pfx"),
         "APPLICATION_POLICIES": policies},
    )
    try:
        return CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()


@pytest.mark.parametrize("policies", ["1.40.1", "0.40", "1.3." + "9" * 40])
def test_an_oid_that_cannot_be_encoded_is_refused_before_the_ca_is_contacted(
    tmp_path: Path, policies
) -> None:
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))

    with pytest.raises(ConfigurationError, match="neither a dotted OID"):
        _policy_request(tmp_path, enroller, policies)

    assert enroller.calls == []
    assert not (tmp_path / "out.pfx").exists()


def test_a_policy_named_twice_is_requested_once(tmp_path: Path) -> None:
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))

    _policy_request(
        tmp_path, enroller, f"Client Authentication, {CLIENT_AUTH_OID}, client authentication"
    )

    assert issued_application_policies(self_sign(enroller.calls[0]["csr"])) == (CLIENT_AUTH_OID,)


def test_a_ca_that_keeps_only_some_policies_reports_both_halves(tmp_path: Path) -> None:
    from cryptography import x509

    kept = x509.CertificatePolicies(
        [x509.PolicyInformation(x509.ObjectIdentifier(CLIENT_AUTH_OID), None)]
    ).public_bytes()

    result = _policy_request(
        tmp_path,
        PolicyRewritingEnroller(kept),
        "Client Authentication, Certificate Request Agent",
    )

    messages = " ".join(result.messages)
    assert "carries the requested application policy Client Authentication" in messages
    assert "without the requested application policy Certificate Request Agent" in messages


def test_an_unreadable_policy_extension_is_reported_and_the_pfx_kept(tmp_path: Path) -> None:
    result = _policy_request(
        tmp_path, PolicyRewritingEnroller(b"\x04\x02hi"), "Client Authentication"
    )

    assert result.status == "ok"
    assert (tmp_path / "out.pfx").exists()
    messages = " ".join(result.messages)
    assert "could not be read" in messages
    # Nothing is claimed either way about a value that could not be read.
    assert "The issued certificate carries the requested" not in messages
    assert "without the requested" not in messages


BAD_REQUEST_OPTIONS = [
    ("PROTOCOL", "nope", "PROTOCOL must be one of"),
    ("SAN", "nope", "SAN must be one of"),
    ("SID", "S-1-5", "not a SID"),
    ("UPN", "a&b@example.test", "must not contain '&'"),
    ("SUBJECT", "x" * 65, "SUBJECT must be"),
    ("SUBJECT", "ż" * 33, "SUBJECT must be"),
    ("SUBJECT", "😀" * 17, "SUBJECT must be"),
    ("SUBJECT", "a\tb", "SUBJECT must be"),
    ("APPLICATION_POLICIES", "1.40.1", "neither a dotted OID"),
]


@pytest.mark.parametrize(("option", "value", "message"), BAD_REQUEST_OPTIONS)
def test_request_refuses_a_bad_option_before_contacting_the_ca(
    tmp_path: Path, option, value, message
) -> None:
    output = tmp_path / "out.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output), option: value}
    )
    try:
        with pytest.raises(ConfigurationError, match=message):
            CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()


@pytest.mark.parametrize(("option", "value", "message"), BAD_REQUEST_OPTIONS)
def test_check_refuses_what_the_request_would_refuse(
    tmp_path: Path, option, value, message
) -> None:
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(tmp_path / "out.pfx"), option: value},
    )
    try:
        with pytest.raises(ConfigurationError, match=message):
            CertRequestService(enroller).check(context)
    finally:
        context.workspace.close()


def test_check_refuses_an_output_that_could_not_be_claimed(tmp_path: Path) -> None:
    taken = tmp_path / "taken.pfx"
    taken.write_bytes(b"keep me")
    # The key of an unissued request is written next to the PFX.
    (tmp_path / "other.pfx.key.pem").write_bytes(b"keep me")
    service = CertRequestService(FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED)))
    context = _context(tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1"})
    try:
        for output, message in (
            (taken, "already exists"),
            (tmp_path / "missing" / "out.pfx", "cannot be created"),
            (tmp_path / "other.pfx", "key file .* already exists"),
        ):
            values = {**context.values, "OUTPUT": str(output)}
            with pytest.raises(ConfigurationError, match=message):
                service.check(replace(context, values=values))
    finally:
        context.workspace.close()

    assert taken.read_bytes() == b"keep me"
    assert not (tmp_path / "missing").exists()
    assert not (tmp_path / "other.pfx").exists()


@pytest.mark.parametrize("subject", ["x" * 64, "ż" * 32, "😀" * 16])
def test_check_passes_a_valid_request_and_touches_nothing(tmp_path: Path, subject: str) -> None:
    output = tmp_path / "out.pfx"
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output), "SUBJECT": subject},
    )
    try:
        CertRequestService(enroller).check(context)
    finally:
        context.workspace.close()

    assert enroller.calls == []
    assert not output.exists()
    assert not output.with_name(output.name + ".key.pem").exists()


def test_an_output_path_the_system_cannot_express_is_a_configuration_error(tmp_path) -> None:
    from ce2t.application.outputs import create_private

    with pytest.raises(ConfigurationError, match="OUTPUT .* cannot be created"):
        create_private(tmp_path / "a\x00b")


class DirectoryNamingEnroller(FakeEnroller):
    """A CA whose template builds the SAN from the directory, ignoring the requested one."""

    def __init__(self, outcome: EnrollmentOutcome, issued_upn: str) -> None:
        super().__init__(outcome)
        self.issued_upn = issued_upn

    def request(self, **kwargs) -> EnrollmentOutcome:
        self.calls.append(kwargs)
        return replace(
            self.outcome, certificate=self_sign(kwargs["csr"], upn=self.issued_upn)
        )


def test_default_output_is_named_after_the_issued_upn_not_the_requested_one(
    tmp_path: Path,
) -> None:
    enroller = DirectoryNamingEnroller(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=86),
        issued_upn="bwayne@example.test",
    )
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC9ad", "UPN": "administrator@example.test"},
    )
    try:
        result = CertRequestService(enroller).run(context)
        directory = context.workspace.directory
    finally:
        context.workspace.close()

    assert result.artifacts[0].path == str(directory / "bwayne_example.pfx")
    assert result.artifacts[0].principal == "bwayne@example.test"
    assert not (directory / "administrator_example.pfx").exists()
    assert load_pfx((directory / "bwayne_example.pfx").read_bytes(), "")[0].startswith(
        b"-----BEGIN CERTIFICATE-----"
    )


def test_default_output_is_named_after_the_issued_common_name_without_a_upn(
    tmp_path: Path,
) -> None:
    context = _context(
        tmp_path, {"CA": "TEST-CA", "TEMPLATE": "ESC1", "SUBJECT": "victim"}
    )
    try:
        result = CertRequestService(_issuing_enroller()).run(context)
        directory = context.workspace.directory
    finally:
        context.workspace.close()

    assert result.artifacts[0].path == str(directory / "victim_example.pfx")
    assert not (directory / "operator_example.pfx").exists()


def test_a_matching_issued_identity_keeps_the_name_it_claimed(tmp_path: Path) -> None:
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "UPN": "administrator@example.test"},
    )
    try:
        result = CertRequestService(_issuing_enroller()).run(context)
        directory = context.workspace.directory
    finally:
        context.workspace.close()

    assert result.artifacts[0].path == str(directory / "administrator_example.pfx")


def test_an_explicit_output_is_never_renamed(tmp_path: Path) -> None:
    output = tmp_path / "loot.pfx"
    enroller = DirectoryNamingEnroller(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=86),
        issued_upn="bwayne@example.test",
    )
    context = _context(
        tmp_path,
        {"CA": "TEST-CA", "TEMPLATE": "ESC9ad", "UPN": "administrator@example.test",
         "OUTPUT": str(output)},
    )
    try:
        result = CertRequestService(enroller).run(context)
    finally:
        context.workspace.close()

    assert result.artifacts[0].path == str(output)
    assert output.exists()


def test_a_upn_the_ca_replaced_is_reported(tmp_path: Path) -> None:
    enroller = DirectoryNamingEnroller(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=86),
        issued_upn="bwayne@example.test",
    )
    result = _run(
        tmp_path,
        enroller,
        {"CA": "TEST-CA", "TEMPLATE": "ESC9ad", "UPN": "administrator@example.test",
         "OUTPUT": str(tmp_path / "loot.pfx")},
    )

    joined = " ".join(result.messages)
    assert "[WARNING]" in joined
    assert "carries UPN bwayne@example.test" in joined
    assert "not the requested administrator@example.test" in joined
    assert "from the directory" in joined


def test_a_upn_the_ca_dropped_is_reported(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        MappingEnroller(drop_san=True),
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "UPN": "victim@example.test",
         "OUTPUT": str(tmp_path / "loot.pfx")},
    )

    joined = " ".join(result.messages)
    assert "[WARNING]" in joined
    assert "requested UPN victim@example.test" in joined
    assert "carries none" in joined


def test_an_honoured_upn_is_not_reported(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        MappingEnroller(),
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "UPN": "victim@example.test",
         "OUTPUT": str(tmp_path / "loot.pfx")},
    )

    joined = " ".join(result.messages)
    assert "Issued to CN=operator (UPN victim@example.test)" in joined
    assert "UPN" not in joined.split("[WARNING]")[-1] or "[WARNING]" not in joined


def test_a_request_without_a_upn_is_not_reported_as_changed(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        MappingEnroller(drop_san=True),
        {"CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(tmp_path / "loot.pfx")},
    )

    assert "[WARNING]" not in " ".join(result.messages)
