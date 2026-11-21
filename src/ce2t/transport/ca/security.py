from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass

from ce2t.codecs.ca_policy import parse_policy_acl
from ce2t.codecs.ca_templates import parse_templates
from ce2t.exceptions import TransportError
from ce2t.transport.auth import CredentialMaterial


@dataclass(frozen=True, slots=True)
class CASecurityTarget:
    domain: str
    ca_name: str
    ca_host: str
    address: str = ""


class CASecurityTransport:
    """Isolated MS-CSRA access to the CA security and template publication properties."""

    def read_templates(self, target: CASecurityTarget, credentials: CredentialMaterial) -> bytes:
        return self._worker(target, credentials, "read", property_name="templates")

    def write_templates(
        self, target: CASecurityTarget, credentials: CredentialMaterial, *,
        expected: bytes, templates: bytes,
    ) -> bytes:
        parse_templates(expected)
        parse_templates(templates)
        return self._worker(target, credentials, "write", expected, templates, "templates")

    def read(self, target: CASecurityTarget, credentials: CredentialMaterial) -> bytes:
        return self._worker(target, credentials, "read")

    def write(
        self, target: CASecurityTarget, credentials: CredentialMaterial, *,
        expected: bytes, security: bytes,
    ) -> bytes:
        """Re-read, compare, write once, and verify; MS-CSRA has no atomic CAS."""
        parse_policy_acl(expected)
        parse_policy_acl(security)
        return self._worker(target, credentials, "write", expected, security)

    @staticmethod
    def _worker(
        target: CASecurityTarget, credentials: CredentialMaterial, operation: str,
        expected: bytes = b"", security: bytes = b"",
        property_name: str = "security",
    ) -> bytes:
        payload = json.dumps({
            "address": target.address or target.ca_host,
            "remote_name": target.ca_host,
            "ca_name": target.ca_name, "domain": target.domain,
            "username": credentials.username, "secret": credentials.secret,
            "method": credentials.method.value, "operation": operation,
            "kdc_host": credentials.kdc_host,
            "expected": expected.hex(), "security": security.hex(),
            "property": property_name,
        })
        try:
            response = subprocess.run(  # noqa: S603
                [sys.executable, "-m", "ce2t.transport.ca.security_worker"],
                input=payload, capture_output=True, text=True, timeout=60, check=False,
            )
            if response.returncode:
                raise TransportError(f"CA {property_name} worker failed; details redacted")
            result = json.loads(response.stdout)
            if not isinstance(result, dict) or not isinstance(result.get("error"), str):
                raise ValueError("Malformed CA security result")
            if result["error"]:
                raise TransportError(result["error"])
            data = bytes.fromhex(result["security"])
            if property_name == "templates":
                parse_templates(data)
            else:
                parse_policy_acl(data)
            return data
        except subprocess.TimeoutExpired:
            raise TransportError(
                f"CA {property_name} RPC timed out; write outcome may be unknown"
            ) from None
        except (OSError, ValueError, TypeError, KeyError):
            raise TransportError(f"CA {property_name} response unavailable or malformed") from None
