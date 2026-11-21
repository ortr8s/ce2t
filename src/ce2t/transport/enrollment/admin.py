from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from ce2t.models.certificate import ResubmitOutcome
from ce2t.transport.auth import CredentialMaterial


class CertificateAdministrator:
    def resubmit(
        self,
        *,
        ca_name: str,
        ca_host: str,
        address: str,
        request_id: int,
        domain: str,
        credentials: CredentialMaterial,
        timeout: float = 60,
    ) -> ResubmitOutcome:
        payload = json.dumps({
            "address": address or ca_host,
            "remote_name": ca_host,
            "ca_name": ca_name,
            "request_id": request_id,
            "domain": domain,
            "username": credentials.username,
            "secret": credentials.secret,
            "method": credentials.method.value,
            "kdc_host": credentials.kdc_host,
        })
        try:
            result = subprocess.run(  # noqa: S603
                [sys.executable, "-m", "ce2t.transport.enrollment.admin_worker"],
                input=payload,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode:
                return ResubmitOutcome(errors=("ResubmitRequest worker failed; details redacted",))
            return _outcome(json.loads(result.stdout))
        except subprocess.TimeoutExpired:
            return ResubmitOutcome(errors=("ResubmitRequest timed out",))
        except (OSError, ValueError, TypeError, KeyError):
            return ResubmitOutcome(errors=("ResubmitRequest response unavailable or malformed",))


def _outcome(value: Any) -> ResubmitOutcome:
    if not isinstance(value, dict):
        raise ValueError("Expected a resubmission outcome object")
    code, errors = value["disposition"], value.get("errors", [])
    if code is not None and (type(code) is not int or not 0 <= code <= 0xFFFFFFFF):
        raise ValueError("Invalid disposition")
    if not isinstance(errors, list) or any(not isinstance(item, str) for item in errors):
        raise ValueError("Invalid errors")
    if code is None and not errors:
        raise ValueError("Missing disposition and error")
    return ResubmitOutcome(disposition=code, errors=tuple(errors))
