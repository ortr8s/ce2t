from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from conftest import snapshot_factory

from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.analysis.checks.esc15 import ESC15Check
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError
from ce2t.models import ReferenceRole, TemplatePublication
from ce2t.shell.session_context import RuntimeContext


def _context(tmp_path: Path, snapshot=None, findings=None) -> RuntimeContext:
    snapshot = snapshot_factory() if snapshot is None else snapshot
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    findings = ESC1Check().evaluate(snapshot) if findings is None else findings
    context.workspace.save_assessment(snapshot, findings, "scan/all")
    context.select_module("cert/request")
    return context


def _two_ca_snapshot():
    snapshot = snapshot_factory()
    first = snapshot.certificate_authorities[0]
    second = replace(first, stable_id="ca-2", name="SECOND-CA", dns_host_name="ca02.example.test")
    template = snapshot.certificate_templates[0]
    return replace(
        snapshot,
        certificate_authorities=(first, second),
        publications=(
            TemplatePublication(ca_id=first.stable_id, template_id=template.stable_id),
            TemplatePublication(ca_id=second.stable_id, template_id=template.stable_id),
        ),
    )


def test_esc1_finding_carries_one_path_per_publishing_ca() -> None:
    finding = ESC1Check().evaluate(_two_ca_snapshot())[0]

    assert len(finding.related) == 2
    assert [path.first(ReferenceRole.ISSUING_CA).name for path in finding.related] == [
        "SECOND-CA",
        "TEST-CA",
    ]
    assert finding.related[0].first(ReferenceRole.TEMPLATE).name == "ESC1"


def test_binding_a_finding_fills_ca_and_template(tmp_path: Path) -> None:
    context = _context(tmp_path)
    try:
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)

        assert context.module_values["CA"] == "TEST-CA"
        assert context.module_values["TEMPLATE"] == "ESC1"
        assert context.module_value_sources["TEMPLATE"] == "finding"
        assert context.module_value_sources["FINDING_ID"] == "operator"
        # Only an ESC15 finding is about application policies.
        assert "APPLICATION_POLICIES" not in context.module_values
        # The identity to impersonate is never derived from the finding.
        assert "UPN" not in context.module_values
    finally:
        context.close()


def test_operator_value_wins_and_survives_rebinding(tmp_path: Path) -> None:
    context = _context(tmp_path, snapshot=_two_ca_snapshot())
    try:
        finding = context.workspace.active_findings()[0]
        context.set_option("TEMPLATE", "ChosenByHand")
        context.set_option("FINDING_ID", finding.id)

        assert context.module_values["TEMPLATE"] == "ChosenByHand"
        assert context.module_values["CA"] == "SECOND-CA"

        context.set_option("FINDING_PATH", "2")

        assert context.module_values["CA"] == "TEST-CA"
        assert context.module_values["TEMPLATE"] == "ChosenByHand"
    finally:
        context.close()


def test_unsetting_an_override_falls_back_to_the_derived_value(tmp_path: Path) -> None:
    context = _context(tmp_path)
    try:
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)
        context.set_option("TEMPLATE", "ChosenByHand")
        context.unset_option("TEMPLATE")

        assert context.module_values["TEMPLATE"] == "ESC1"
        assert context.module_value_sources["TEMPLATE"] == "finding"
    finally:
        context.close()


def test_selecting_another_module_drops_bound_values(tmp_path: Path) -> None:
    context = _context(tmp_path)
    try:
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)
        context.select_module("scan/all")

        assert context.module_values == {}
        assert context.module_value_sources == {}
    finally:
        context.close()


def test_finding_without_references_is_refused(tmp_path: Path) -> None:
    snapshot = snapshot_factory()
    legacy = [replace(finding, related=()) for finding in ESC1Check().evaluate(snapshot)]
    context = _context(tmp_path, snapshot=snapshot, findings=legacy)
    try:
        with pytest.raises(ConfigurationError, match="re-run scan/all"):
            context.set_option("FINDING_ID", legacy[0].id)
    finally:
        context.close()


@pytest.mark.parametrize("path_value", ["0", "3", "first", "²"])
def test_out_of_range_finding_path_is_refused(tmp_path: Path, path_value: str) -> None:
    context = _context(tmp_path, snapshot=_two_ca_snapshot())
    try:
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)
        with pytest.raises(ConfigurationError, match="FINDING_PATH must be between 1 and 2"):
            context.set_option("FINDING_PATH", path_value)
    finally:
        context.close()


def test_unknown_finding_is_refused(tmp_path: Path) -> None:
    context = _context(tmp_path)
    try:
        with pytest.raises(ConfigurationError, match="Active finding not found"):
            context.set_option("FINDING_ID", "no-such-finding")
    finally:
        context.close()


def _rescan(context: RuntimeContext, snapshot=None, findings=None) -> list:
    snapshot = replace(snapshot_factory() if snapshot is None else snapshot, scan_id="scan-0002")
    findings = ESC1Check().evaluate(snapshot) if findings is None else findings
    context.workspace.save_assessment(snapshot, findings, "scan/all")
    return findings


def test_refused_finding_id_leaves_every_option_untouched(tmp_path: Path) -> None:
    context = _context(tmp_path)
    try:
        bound = context.workspace.active_findings()[0].id
        context.set_option("FINDING_ID", bound)
        before = (dict(context.module_values), dict(context.module_value_sources))

        with pytest.raises(ConfigurationError, match="Active finding not found"):
            context.set_option("FINDING_ID", "no-such-finding")

        assert (context.module_values, context.module_value_sources) == before
    finally:
        context.close()


def test_superseded_finding_points_at_its_replacement(tmp_path: Path) -> None:
    context = _context(tmp_path)
    try:
        context.set_option("OUTPUT", "loot.pfx")
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)
        replacement = _rescan(context)[0]

        with pytest.raises(ConfigurationError, match=f"same finding is now {replacement.id}"):
            context.bind_finding_options()
        # A refused unset changes nothing either.
        with pytest.raises(ConfigurationError, match="superseded"):
            context.unset_option("OUTPUT")
        assert context.module_values["OUTPUT"] == "loot.pfx"

        context.set_option("FINDING_ID", replacement.id)
        assert context.module_values["TEMPLATE"] == "ESC1"
    finally:
        context.close()


def test_finding_fixed_since_binding_is_refused(tmp_path: Path) -> None:
    context = _context(tmp_path)
    try:
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)
        _rescan(context, findings=[])

        with pytest.raises(ConfigurationError, match="no longer reported by the latest scan"):
            context.bind_finding_options()
    finally:
        context.close()


def test_switching_workspace_drops_the_binding_but_keeps_operator_values(
    tmp_path: Path,
) -> None:
    context = _context(tmp_path)
    try:
        context.set_option("OUTPUT", "loot.pfx")
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)

        assert context.switch_workspace("other") is True
        assert context.module_values == {"OUTPUT": "loot.pfx"}
        assert context.module_value_sources == {"OUTPUT": "operator"}
        assert context.switch_workspace("lab") is False
    finally:
        context.close()


def test_finding_of_an_unsupported_esc_is_refused(tmp_path: Path) -> None:
    snapshot = snapshot_factory()
    other = [replace(finding, esc_id="ESC2") for finding in ESC1Check().evaluate(snapshot)]
    context = _context(tmp_path, snapshot=snapshot, findings=other)
    try:
        with pytest.raises(ConfigurationError, match="no preset for ESC2"):
            context.set_option("FINDING_ID", other[0].id)
        assert "FINDING_ID" not in context.module_values
    finally:
        context.close()


def test_run_refuses_a_binding_superseded_since_it_was_set(tmp_path: Path) -> None:
    from io import StringIO

    from rich.console import Console

    from ce2t.output.console import ConsoleRenderer
    from ce2t.shell.interactive_shell import InteractiveShell

    class ConnectedSession:
        connected = True

        def disconnect(self) -> None:
            pass

    context = RuntimeContext(
        Settings(workspace_root=tmp_path), session_manager=ConnectedSession()
    )
    snapshot = snapshot_factory()
    context.workspace.save_assessment(snapshot, ESC1Check().evaluate(snapshot), "scan/all")
    output = StringIO()
    shell = InteractiveShell(
        context, ConsoleRenderer(Console(file=output, width=200, color_system=None))
    )
    try:
        shell.dispatch("use cert/request")
        shell.dispatch(f"set FINDING_ID {context.workspace.active_findings()[0].id}")
        replacement = _rescan(context)[0]
        shell.dispatch("run")

        assert f"same finding is now {replacement.id}" in output.getvalue()
    finally:
        context.close()


def test_binding_an_esc15_finding_fills_ca_template_and_a_policy(tmp_path: Path) -> None:
    snapshot = snapshot_factory()
    template = replace(snapshot.certificate_templates[0], schema_version=1)
    snapshot = replace(snapshot, certificate_templates=(template,))
    findings = ESC15Check().evaluate(snapshot)
    context = _context(tmp_path, snapshot=snapshot, findings=findings)
    try:
        context.set_option("FINDING_ID", context.workspace.active_findings()[0].id)

        assert context.module_values["CA"] == "TEST-CA"
        assert context.module_values["TEMPLATE"] == "ESC1"
        # Without a policy the request is an ordinary enrollment and tests nothing.
        assert context.module_values["APPLICATION_POLICIES"] == "Client Authentication"
        assert context.module_value_sources["APPLICATION_POLICIES"] == "finding"
        # Which policy to name decides the ESC15 variant, so the operator's choice wins.
        context.set_option("APPLICATION_POLICIES", "Certificate Request Agent")
        context.bind_finding_options()
        assert context.module_values["APPLICATION_POLICIES"] == "Certificate Request Agent"
    finally:
        context.close()
