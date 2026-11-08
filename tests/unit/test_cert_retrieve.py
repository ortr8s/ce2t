from __future__ import annotations

from pathlib import Path

import pytest
from test_cert_modules import _context
from test_certificate_codec import self_sign

from ce2t.application.cert_retrieve import CertRetrieveService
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


def test_issued_request_is_packaged_with_the_saved_key(tmp_path: Path) -> None:
    key_path, certificate = _saved_request(tmp_path)
    retriever = FakeRetriever(
        EnrollmentOutcome(disposition=Disposition.ISSUED, request_id=7, certificate=certificate)
    )
    context = _context(tmp_path, _values(tmp_path, key_path, PFX_PASSWORD="pass"))
    try:
        result = CertRetrieveService(retriever).run(context)
    finally:
        context.workspace.close()

    output = tmp_path / "loot.pfx"
    assert result.status == "ok"
    # The saved key and the retrieved certificate are paired into a usable PFX.
    assert load_pfx(output.read_bytes(), "pass")[0].startswith(b"-----BEGIN CERTIFICATE-----")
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


@pytest.mark.parametrize("request_id", ["0", "-1", "abc", ""])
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
