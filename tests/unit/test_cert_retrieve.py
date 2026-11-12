from __future__ import annotations

from pathlib import Path

import pytest
from test_cert_modules import FailingOutput, _context
from test_certificate_codec import self_sign

from ce2t.application.cert.retrieve import CertRetrieveService
from ce2t.codecs.certificate import build_request, load_pfx, private_key_pem
from ce2t.exceptions import ConfigurationError
from ce2t.models.certificate import Disposition, EnrollmentOutcome


class FakeRetriever:
    """Stands in for CertificateEnroller; records the retrieve call and returns a fixed outcome."""

    def __init__(self, outcome: EnrollmentOutcome) -> None:
        self.outcome = outcome
        self.calls: list[dict] = []

    def retrieve(self, **kwargs) -> EnrollmentOutcome:
        self.calls.append(kwargs)
        return self.outcome


def _saved_request(tmp_path: Path) -> tuple[Path, bytes]:
    """A kept key file and the certificate a CA would issue for its request."""
    csr, key = build_request("operator", "victim@example.test")
    key_path = tmp_path / "loot.pfx.key.pem"
    key_path.write_bytes(private_key_pem(key))
    return key_path, self_sign(csr)


def _values(tmp_path: Path, key_path: Path, **overrides: str) -> dict[str, str]:
    values = {
        "CA": "TEST-CA",
        "REQUEST_ID": "7",
        "KEY": str(key_path),
        "OUTPUT": str(tmp_path / "loot.pfx"),
    }
    values.update(overrides)
    return values


@pytest.mark.parametrize("encrypt", [None, "false", "true"])
def test_issued_request_is_packaged_with_the_saved_key(tmp_path: Path, encrypt) -> None:
    key_path, certificate = _saved_request(tmp_path)
    retriever = FakeRetriever(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=7, certificate=certificate)
    )
    options = {"ENCRYPT_PFX": encrypt} if encrypt is not None else {}
    context = _context(tmp_path, _values(tmp_path, key_path, **options), pfx_password="pass")
    try:
        result = CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()

    output = tmp_path / "loot.pfx"
    assert result.status == "ok"
    # The saved key and the retrieved certificate are paired into a usable PFX.
    password = "pass" if encrypt == "true" else ""
    assert load_pfx(output.read_bytes(), password)[0].startswith(b"-----BEGIN CERTIFICATE-----")
    if encrypt == "true":
        with pytest.raises(ValueError):
            load_pfx(output.read_bytes(), "")
    assert result.artifacts[0].kind == "PFX"
    assert "victim@example.test" in " ".join(result.messages)
    assert "cert/auth" in " ".join(result.messages)
    # The retrieve call targets the request id over the chosen protocol.
    assert retriever.calls[0]["request_id"] == 7
    assert retriever.calls[0]["ca_name"] == "TEST-CA"


@pytest.mark.parametrize("disposition", [Disposition.PENDING, Disposition.DENIED])
def test_a_still_unissued_request_writes_no_pfx_and_keeps_the_key(
    tmp_path: Path, disposition
) -> None:
    key_path, _ = _saved_request(tmp_path)
    retriever = FakeRetriever(EnrollmentOutcome(disposition=disposition, request_id=7))
    context = _context(tmp_path, _values(tmp_path, key_path))
    try:
        result = CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()

    assert result.status == "pending"
    assert disposition.value in " ".join(result.messages)
    assert not (tmp_path / "loot.pfx").exists()
    # The key is untouched, so the operator can retrieve again later.
    assert key_path.exists()


@pytest.mark.parametrize("request_id", ["0", "-1", "abc", "", "4294967296"])
def test_a_bad_request_id_is_refused_before_retrieving(tmp_path: Path, request_id: str) -> None:
    key_path, _ = _saved_request(tmp_path)
    retriever = FakeRetriever(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(tmp_path, _values(tmp_path, key_path, REQUEST_ID=request_id))
    try:
        with pytest.raises(ConfigurationError, match="REQUEST_ID must be a positive integer"):
            CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()
    assert retriever.calls == []


def test_a_missing_key_file_is_refused_before_retrieving(tmp_path: Path) -> None:
    retriever = FakeRetriever(EnrollmentOutcome(disposition=Disposition.ISSUED))
    values = _values(tmp_path, tmp_path / "absent.key.pem")
    context = _context(tmp_path, values)
    try:
        with pytest.raises(ConfigurationError, match="KEY could not be read"):
            CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()
    assert retriever.calls == []


def test_a_key_file_that_is_not_a_key_is_refused(tmp_path: Path) -> None:
    key_path = tmp_path / "loot.pfx.key.pem"
    key_path.write_bytes(b"not a private key")
    retriever = FakeRetriever(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(tmp_path, _values(tmp_path, key_path))
    try:
        with pytest.raises(ConfigurationError, match="not a usable RSA private key"):
            CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()
    assert retriever.calls == []


def test_a_key_that_does_not_match_the_certificate_is_refused(tmp_path: Path) -> None:
    # The retrieved certificate belongs to a different request than the saved key.
    csr, _ = build_request("operator", "victim@example.test")
    certificate = self_sign(csr)
    key_path = tmp_path / "loot.pfx.key.pem"
    _, other_key = build_request("operator", "")
    key_path.write_bytes(private_key_pem(other_key))
    retriever = FakeRetriever(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=7, certificate=certificate)
    )
    context = _context(tmp_path, _values(tmp_path, key_path))
    try:
        with pytest.raises(ConfigurationError, match="does not match request 7"):
            CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()
    # A mismatch leaves no partial PFX behind.
    assert not (tmp_path / "loot.pfx").exists()


@pytest.mark.parametrize("stage", ["write", "close"])
def test_output_errors_remove_partial_pfx_and_preserve_key(tmp_path, monkeypatch, stage):
    from ce2t.application.cert import retrieve as cert_retrieve

    key_path, certificate = _saved_request(tmp_path)
    original_key = key_path.read_bytes()
    retriever = FakeRetriever(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=7, certificate=certificate)
    )
    create = cert_retrieve.create_private
    monkeypatch.setattr(
        cert_retrieve, "create_private", lambda path: FailingOutput(create(path), stage)
    )
    context = _context(tmp_path, _values(tmp_path, key_path))
    try:
        with pytest.raises(ConfigurationError, match="PFX could not be written"):
            CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()

    assert not (tmp_path / "loot.pfx").exists()
    assert key_path.read_bytes() == original_key


def test_transport_failure_is_an_error_not_pending_approval(tmp_path):
    key_path, _ = _saved_request(tmp_path)
    retriever = FakeRetriever(
        EnrollmentOutcome(disposition=Disposition.FAILED, errors=("RPC timed out",))
    )
    context = _context(tmp_path, _values(tmp_path, key_path))
    try:
        result = CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()

    assert result.status == "error"
    assert "RPC timed out" in " ".join(result.messages)
    assert not (tmp_path / "loot.pfx").exists()
    assert key_path.exists()


def test_encrypted_key_reports_a_configuration_error(tmp_path):
    from cryptography.hazmat.primitives import serialization

    _, key = build_request("operator")
    key_path = tmp_path / "encrypted.key.pem"
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"passphrase"),
    ))
    retriever = FakeRetriever(EnrollmentOutcome(disposition=Disposition.ISSUED))
    context = _context(tmp_path, _values(tmp_path, key_path))
    try:
        with pytest.raises(ConfigurationError, match="not a usable RSA private key"):
            CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()

    assert retriever.calls == []
    assert not (tmp_path / "loot.pfx").exists()
