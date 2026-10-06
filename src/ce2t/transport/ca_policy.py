from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from dataclasses import asdict, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from impacket import nt_errors

from ce2t.models.ca import CertificateAuthority
from ce2t.models.ca_policy import AgentRestrictionObservation, CAServicePolicy
from ce2t.transport.auth import CredentialMaterial

REGISTRY_PIPE_UNAVAILABLE = frozenset({
    nt_errors.STATUS_OBJECT_NAME_NOT_FOUND,
    nt_errors.STATUS_OBJECT_PATH_NOT_FOUND,
    nt_errors.STATUS_PIPE_NOT_AVAILABLE,
})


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
        field_sources=tuple(tuple(item) for item in value.get("field_sources", ())),
        rrp_connection_status=value.get("rrp_connection_status"),
        service_actions=tuple(value.get("service_actions", ())),
        agent_restrictions_observation=(
            AgentRestrictionObservation(**value["agent_restrictions_observation"])
            if value.get("agent_restrictions_observation") is not None else None
        ),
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
        progress: Callable[[str], None] = lambda _: None,
    ) -> CAServicePolicy:
        payload = json.dumps(
            {
                "address": address or ca.dns_host_name,
                "remote_name": ca.dns_host_name,
                "ca_name": ca.name,
                "domain": domain,
                "username": credentials.username,
                "secret": credentials.secret,
                "method": credentials.method.value,
            }
        )
        primary = self._worker("ce2t.transport.ca_csra", payload, timeout)
        sources = {name: "MS-CSRA" for name in _available_fields(primary)}
        if _needs_fallback(primary):
            progress(f"MS-CSRA evidence incomplete for {ca.name}; trying Remote Registry (RRP)")
            fallback = self._worker("ce2t.transport.ca_rrp", payload, timeout)
            for action in fallback.service_actions:
                progress(action)
            if fallback.rrp_connection_status in REGISTRY_PIPE_UNAVAILABLE:
                fallback = self._recover_registry(payload, fallback, timeout, progress)
            updates: dict[str, Any] = {}
            for name in _available_fields(fallback):
                if name in {"agent_restrictions", "restrictions_enabled"}:
                    continue  # Merge the restriction state, descriptor and observation together.
                if name in sources:
                    continue
                # RequestDisposition belongs to the active policy module. Never
                # combine it with a different module read by the other transport.
                if (
                    name == "request_disposition"
                    and primary.policy_module
                    and (fallback.policy_module != primary.policy_module)
                ):
                    continue
                updates[name] = getattr(fallback, name)
                sources[name] = "RRP"
            if primary.restrictions_enabled is None:
                for name in (
                    "restrictions_enabled", "agent_restrictions", "agent_restrictions_observation"
                ):
                    updates[name] = getattr(fallback, name)
                    sources.pop(name, None)
                    if name in _available_fields(fallback):
                        sources[name] = "RRP"
            primary = replace(
                primary,
                **updates,
                errors=primary.errors + tuple(f"RRP: {error}" for error in fallback.errors),
                rrp_connection_status=fallback.rrp_connection_status,
                service_actions=fallback.service_actions,
            )
        return replace(
            primary,
            reader_identity=credentials.username,
            field_sources=tuple(sorted(sources.items())),
        )

    def _recover_registry(
        self,
        payload: str,
        initial: CAServicePolicy,
        timeout: float,
        progress: Callable[[str], None],
    ) -> CAServicePolicy:
        settings = json.loads(payload)
        progress(
            f"RemoteRegistry unavailable on {settings['address']}; attempting temporary "
            "service start with the connected account"
        )
        with TemporaryDirectory(prefix="ce2t-registry-") as directory:
            journal = Path(directory) / "service.json"
            settings["service_journal"] = str(journal)
            enabled = CAServicePolicy()
            restored = CAServicePolicy()
            result = initial
            try:
                settings["service_action"] = "enable"
                enabled = self._worker(
                    "ce2t.transport.ca_rrp_recovery", json.dumps(settings), timeout
                )
                for action in enabled.service_actions:
                    progress(action)
                if not enabled.errors:
                    result = self._worker("ce2t.transport.ca_rrp", payload, timeout)
                    for action in result.service_actions:
                        progress(action)
            finally:
                # The worker journals BEFORE changing service state. A fresh
                # cleanup process is therefore used even if enable/read times out.
                if journal.exists():
                    progress(f"Restoring RemoteRegistry's original state on {settings['address']}")
                    settings["service_action"] = "restore"
                    restored = self._worker(
                        "ce2t.transport.ca_rrp_recovery", json.dumps(settings), timeout
                    )
                    if restored.errors:
                        state = json.loads(journal.read_text())
                        message = (
                            f"RemoteRegistry restoration NOT confirmed on {settings['address']}; "
                            f"original state=stopped, startup_type={state['original_start_type']}. "
                            "Manual restoration may be required."
                        )
                        restored = replace(restored, errors=restored.errors + (message,))
                        progress(message)
                    for action in restored.service_actions:
                        progress(action)
            return replace(
                result,
                errors=(
                    initial.errors
                    + enabled.errors
                    + (result.errors if result is not initial else ())
                    + restored.errors
                ),
                service_actions=(
                    initial.service_actions
                    + enabled.service_actions
                    + (result.service_actions if result is not initial else ())
                    + restored.service_actions
                ),
            )

    @staticmethod
    def _worker(module: str, payload: str, timeout: float) -> CAServicePolicy:
        try:
            result = subprocess.run(  # noqa: S603 - fixed module, no shell, no secret argv
                [sys.executable, "-m", module],
                input=payload,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode:
                return CAServicePolicy(errors=("CA policy worker failed; details redacted",))
            value = json.loads(result.stdout)
            if not isinstance(value, dict):
                raise ValueError("Expected a CA policy object")
            return policy_from_dict(value)
        except subprocess.TimeoutExpired:
            return CAServicePolicy(errors=("CA policy RPC timed out",))
        except (OSError, ValueError, TypeError, KeyError):
            return CAServicePolicy(errors=("CA policy response unavailable or malformed",))


def _available_fields(policy: CAServicePolicy) -> tuple[str, ...]:
    return tuple(
        name
        for name in (
            "security",
            "agent_restrictions",
            "restrictions_enabled",
            "policy_module",
            "request_disposition",
        )
        if getattr(policy, name) is not None and getattr(policy, name) != ""
    )


def _needs_fallback(policy: CAServicePolicy) -> bool:
    return (
        policy.security is None
        or policy.restrictions_enabled is None
        or (policy.restrictions_enabled and policy.agent_restrictions is None)
        or not policy.policy_module
        or policy.request_disposition is None
        or bool(policy.errors)
    )
