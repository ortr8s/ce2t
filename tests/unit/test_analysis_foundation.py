import ast
from dataclasses import replace
from pathlib import Path

import pytest

import ce2t.analysis.checks
from ce2t.analysis.acl_analyzer import ACLAnalyzer
from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.analysis.esc_analyzer import CheckRegistry
from ce2t.analysis.exploitability.evaluator import ExploitabilityEvaluator
from ce2t.exceptions import AnalysisError
from ce2t.models import (
    AccessControlEntry,
    EndpointAuthType,
    EndpointProtocol,
    EnrollmentEndpoint,
    SecurityDescriptor,
)
from ce2t.models.constants import GENERIC_WRITE
from ce2t.modules.registry import ModuleRegistry


def test_acl_analysis_and_exploitability_include_generic_write(
    vulnerable_snapshot,
) -> None:
    principal = vulnerable_snapshot.current_principal
    descriptor = SecurityDescriptor(
        owner_sid=None,
        dacl=(
            AccessControlEntry(
                principal_sid=principal.sid,
                access_mask=GENERIC_WRITE,
                allow=True,
            ),
        ),
    )
    template = replace(
        vulnerable_snapshot.certificate_templates[0],
        security_descriptor=descriptor,
    )

    assert ACLAnalyzer.find_dangerous_aces(descriptor) == descriptor.dacl
    assert ACLAnalyzer.has_generic_write(descriptor, principal)
    assert ExploitabilityEvaluator.can_modify_template(template, principal)
    authority = replace(
        vulnerable_snapshot.certificate_authorities[0],
        security_descriptor=descriptor,
    )
    assert ExploitabilityEvaluator.can_modify_ca_directory_object(authority, principal)
    assert ExploitabilityEvaluator.can_manage_ca(authority, principal) is None


def test_endpoint_relay_evaluation_preserves_unknown_evidence() -> None:
    endpoint = EnrollmentEndpoint(
        stable_id="endpoint-id",
        ca_id="ca-id",
        protocol=EndpointProtocol.HTTPS,
        url="https://ca01.example.test/certsrv/",
        source="fixture",
        reachable=True,
        ntlm_enabled=True,
        extended_protection=False,
    )

    assert ExploitabilityEvaluator.can_relay_to_endpoint(endpoint)
    assert not ExploitabilityEvaluator.can_relay_to_endpoint(
        replace(endpoint, extended_protection=True)
    )
    assert not ExploitabilityEvaluator.can_relay_to_endpoint(
        replace(endpoint, reachable=False)
    )
    assert (
        ExploitabilityEvaluator.can_relay_to_endpoint(replace(endpoint, ntlm_enabled=None)) is None
    )
    assert endpoint.authentication is EndpointAuthType.UNKNOWN


def test_explicit_check_registry_rejects_duplicates_and_unknown_checks(
    vulnerable_snapshot,
) -> None:
    registry = CheckRegistry((ESC1Check(),))

    assert registry.esc_ids == ("ESC1",)
    assert len(registry.run_one("esc1", vulnerable_snapshot)) == 1
    with pytest.raises(AnalysisError, match="Duplicate check registration"):
        registry.register(ESC1Check())
    with pytest.raises(AnalysisError, match="Unknown ESC check"):
        registry.run_one("ESC99", vulnerable_snapshot)


def test_every_check_names_a_module_the_registry_can_run() -> None:
    """A finding points the operator at a module by name, so the name has to resolve."""
    declared = {}
    for path in sorted(Path(ce2t.analysis.checks.__file__).parent.glob("esc*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.keyword)
                and node.arg == "exploit_module"
                and isinstance(node.value, ast.Constant)
            ):
                declared[path.stem] = node.value.value

    assert len(declared) == len(CheckRegistry().esc_ids)
    runnable = {module.name for module in ModuleRegistry().all()}
    assert {stem: name for stem, name in declared.items() if name not in runnable} == {}
