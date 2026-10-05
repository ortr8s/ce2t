"""Read-only MS-CSRA policy collection in a bounded, short-lived process.

No certificate requests, registry writes, or service-control calls are exposed.
Secrets travel over stdin, never process arguments, environment, logs, or SQLite.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import asdict, replace
from typing import Any

from ce2t.models.ca import CertificateAuthority
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.transport.auth import CredentialMaterial


def policy_to_dict(policy: CAServicePolicy) -> dict[str, Any]:
    result = asdict(policy)
    for field in ("security", "agent_restrictions"):
        value = getattr(policy, field)
        result[field] = value.hex() if value is not None else None
    return result


def policy_from_dict(value: dict[str, Any]) -> CAServicePolicy:
    return CAServicePolicy(
        security=bytes.fromhex(value["security"]) if value.get("security") is not None else None,
        agent_restrictions=(
            bytes.fromhex(value["agent_restrictions"])
            if value.get("agent_restrictions") is not None
            else None
        ),
        restrictions_enabled=value.get("restrictions_enabled"),
        policy_module=value.get("policy_module", ""),
        request_disposition=value.get("request_disposition"),
        errors=tuple(value.get("errors", ())),
        reader_identity=value.get("reader_identity", ""),
    )


class CAPolicyReader:
    def collect(
        self,
        ca: CertificateAuthority,
        domain: str,
        credentials: CredentialMaterial,
        *,
        address: str = "",
        timeout: float = 30,
    ) -> CAServicePolicy:
        payload = json.dumps(
            {
                "address": address or ca.dns_host_name,
                "ca_name": ca.name,
                "domain": domain,
                "username": credentials.username,
                "secret": credentials.secret,
                "method": credentials.method.value,
            }
        )
        try:
            result = subprocess.run(  # noqa: S603 - fixed module, no shell, no secret argv
                [sys.executable, "-m", "ce2t.transport.ca_rpc"],
                input=payload,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode:
                return CAServicePolicy(errors=("CA policy worker failed; details redacted",))
            return replace(
                policy_from_dict(json.loads(result.stdout)), reader_identity=credentials.username
            )
        except subprocess.TimeoutExpired:
            return CAServicePolicy(errors=("CA policy RPC timed out",))
        except (OSError, ValueError, TypeError, KeyError):
            return CAServicePolicy(errors=("CA policy response unavailable or malformed",))
