"""Drives the MS-ICPR worker in an isolated subprocess, as the CA policy readers do."""
from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from ce2t.models.certificate import Disposition, EnrollmentOutcome
from ce2t.transport.auth import CredentialMaterial

WORKER_MODULE = "ce2t.transport.icpr_worker"


class CertificateEnroller:
    def request(
        self,
        *,
        ca_name: str,
        ca_host: str,
        address: str,
        template: str,
        csr: bytes,
        domain: str,
        credentials: CredentialMaterial,
        upn: str = "",
        timeout: float = 60,
    ) -> EnrollmentOutcome:
        payload = json.dumps(
            {
                "address": address or ca_host,
                "remote_name": ca_host,
                "ca_name": ca_name,
                "template": template,
                "upn": upn,
                "csr": csr.hex(),
                "domain": domain,
                "username": credentials.username,
                "secret": credentials.secret,
                "method": credentials.method.value,
            }
        )
        try:
            # Fixed argv: this interpreter running a module of this package, payload on stdin.
            result = subprocess.run(  # noqa: S603
                [sys.executable, "-m", WORKER_MODULE],
                input=payload,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode:
                return _failed("Certificate enrollment worker failed; details redacted")
            return _outcome(json.loads(result.stdout))
        except subprocess.TimeoutExpired:
            return _failed("Certificate enrollment timed out")
        except (OSError, ValueError, TypeError, KeyError):
            return _failed("Certificate enrollment response unavailable or malformed")


def _outcome(value: Any) -> EnrollmentOutcome:
    if not isinstance(value, dict):
        raise ValueError("Expected an enrollment outcome object")
    certificate = value.get("certificate")
    return EnrollmentOutcome(
        disposition=Disposition(value["disposition"]),
        request_id=int(value.get("request_id", 0)),
        message=str(value.get("message", "")),
        errors=tuple(value.get("errors", ())),
        certificate=bytes.fromhex(certificate) if certificate else None,
    )


def _failed(error: str) -> EnrollmentOutcome:
    return EnrollmentOutcome(disposition=Disposition.FAILED, errors=(error,))
