from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from ce2t.models.certificate import Disposition, EnrollmentOutcome
from ce2t.transport.auth import CredentialMaterial

# MS-ICPR uses the \\cert named pipe (445); MS-WCCE uses DCOM (135 and a dynamic port).
WORKER_MODULES = {
    "icpr": "ce2t.transport.enrollment.icpr_worker",
    "wcce": "ce2t.transport.enrollment.wcce_worker",
}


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
        sid_uri: str = "",
        san_channel: str = "both",
        protocol: str = "icpr",
        timeout: float = 60,
    ) -> EnrollmentOutcome:
        return self._invoke(
            protocol,
            timeout,
            {
                "address": address or ca_host,
                "remote_name": ca_host,
                "ca_name": ca_name,
                "template": template,
                "upn": upn,
                "sid_uri": sid_uri,
                "san_channel": san_channel,
                "csr": csr.hex(),
                "domain": domain,
                "username": credentials.username,
                "secret": credentials.secret,
                "method": credentials.method.value,
                "kdc_host": credentials.kdc_host,
            },
        )

    def retrieve(
        self,
        *,
        ca_name: str,
        ca_host: str,
        address: str,
        request_id: int,
        domain: str,
        credentials: CredentialMaterial,
        protocol: str = "icpr",
        timeout: float = 60,
    ) -> EnrollmentOutcome:
        """Fetch a previously submitted request by id; issued once a manager approved it."""
        return self._invoke(
            protocol,
            timeout,
            {
                "operation": "retrieve",
                "address": address or ca_host,
                "remote_name": ca_host,
                "ca_name": ca_name,
                "request_id": request_id,
                "domain": domain,
                "username": credentials.username,
                "secret": credentials.secret,
                "method": credentials.method.value,
                "kdc_host": credentials.kdc_host,
            },
        )

    @staticmethod
    def _invoke(
        protocol: str, timeout: float, fields: dict[str, Any]
    ) -> EnrollmentOutcome:
        payload = json.dumps(fields)
        try:
            result = subprocess.run(  # noqa: S603
                [sys.executable, "-m", WORKER_MODULES[protocol]],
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
        code=None if value.get("code") is None else int(value["code"]),
    )


def _failed(error: str) -> EnrollmentOutcome:
    return EnrollmentOutcome(disposition=Disposition.FAILED, errors=(error,))
