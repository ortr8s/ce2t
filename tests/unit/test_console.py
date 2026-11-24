from __future__ import annotations

from dataclasses import replace
from io import StringIO

from rich.console import Console

from ce2t.models import Evidence, ExploitabilityStatus, Finding
from ce2t.output.console import ConsoleRenderer

SOURCE_DN = "CN=Agent,CN=Certificate Templates,CN=Public Key Services,DC=lab,DC=local"
TARGET_DN = "CN=User,CN=Certificate Templates,CN=Public Key Services,DC=lab,DC=local"


def _render(finding: Finding, color: bool = False) -> str:
    output = StringIO()
    renderer = ConsoleRenderer(
        Console(
            file=output,
            force_terminal=color,
            color_system="standard" if color else None,
            no_color=not color,
            width=120,
        )
    )
    renderer.print_finding(finding)
    return output.getvalue()


def _finding() -> Finding:
    return Finding(
        id="scan-abc123",
        fingerprint="abc123",
        scan_id="scan",
        esc_id="ESC3",
        title="ESC3: Enrollment-agent impersonation path",
        severity="high",
        confidence="high",
        exploitability=ExploitabilityStatus.UNKNOWN,
        exploitability_reason="Current-actor evaluation has not run",
        affected_object="Agent",
        affected_reference=SOURCE_DN,
        description="An enrollment agent can enroll on behalf of other users.",
        remediation="Restrict enrollment agent rights.",
        evidence=(
            Evidence(
                source_dn=SOURCE_DN,
                attribute_name="pKIExtendedKeyUsage",
                observed_value="1.3.6.1.4.1.311.20.2.1",
                expected_secure_value="No Certificate Request Agent EKU",
                explanation="The template issues enrollment agent certificates.",
            ),
            Evidence(
                source_dn=TARGET_DN,
                attribute_name="msPKI-RA-Signature",
                observed_value="1",
                expected_secure_value="Agent restrictions",
                explanation="The target accepts an agent signature.",
            ),
        ),
        prerequisites=("The actor holds an agent certificate", "The target template is published"),
        exploit_module=None,
    )


def test_finding_card_contains_every_section() -> None:
    text = _render(_finding())

    for expected in (
        "ESC3: Enrollment-agent impersonation path",
        "Finding ID: scan-abc123",
        "Affected Component: Agent",
        "Exploitability Status: unknown",
        "• The actor holds an agent certificate",
        "• The target template is published",
        "An enrollment agent can enroll on behalf of other users.",
        "Object | Attribute",
        "Observed Value",
        "1.3.6.1.4.1.311.20.2.1",
        "Restrict enrollment agent rights.",
    ):
        assert expected in text
    assert "Current-actor evaluation has not run" in text
    assert (
        text.index("Exploitability Reason")
        < text.index("Evidence")
        < text.index("Prerequisites")
        < text.index("Remediation")
    )


def test_finding_card_omits_empty_prerequisites() -> None:
    assert "Prerequisites" not in _render(replace(_finding(), prerequisites=()))


def test_finding_card_colours_exploitability_status() -> None:
    red, green, yellow = "\x1b[1;31m", "\x1b[1;32m", "\x1b[1;33m"
    for status, colour in (
        (ExploitabilityStatus.EXPLOITABLE, red),
        (ExploitabilityStatus.NOT_EXPLOITABLE, green),
        (ExploitabilityStatus.UNKNOWN, yellow),
    ):
        text = _render(replace(_finding(), exploitability=status), color=True)
        assert f"{colour}{status.value}" in text


def test_finding_card_names_object_only_for_foreign_evidence() -> None:
    text = _render(_finding())

    assert "on User" in text
    assert "on Agent" not in text


def test_finding_card_does_not_interpret_markup() -> None:
    text = _render(replace(_finding(), remediation="[bold]x"))

    assert "[bold]x" in text


def test_finding_card_says_a_repeated_explanation_once() -> None:
    # Short enough not to wrap in the explanation column, so it can be counted.
    shared = "Rights evaluated."
    rows = tuple(
        Evidence(
            source_dn=SOURCE_DN,
            attribute_name="nTSecurityDescriptor",
            observed_value=f"Principal {index}: WriteDacl",
            expected_secure_value="Restricted",
            explanation=shared,
        )
        for index in range(3)
    )
    finding = _finding()
    output = _render(replace(finding, evidence=(*rows, finding.evidence[1], rows[0])))
    # Consecutive rows share the text; a later, separated repeat is stated again.
    assert output.count(shared) == 2
    assert output.count("Same as above.") == 2
    # The data keeps every explanation: only the card shortens it.
    assert all(row.explanation == shared for row in rows)


def test_finding_card_shows_why_the_status_was_given() -> None:
    finding = replace(_finding(), exploitability_reason="CA policy requires manual approval")
    output = _render(finding)
    assert "CA policy requires manual approval" in output
    # A section of its own after the description, before the evidence it is drawn from.
    assert (
        output.index(finding.description)
        < output.index("Exploitability Reason")
        < output.index("CA policy requires manual approval")
        < output.index("Evidence")
    )
