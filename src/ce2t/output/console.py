from __future__ import annotations

from rich import box
from rich.console import Console, JustifyMethod
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from ce2t.models import ExploitabilityStatus, Finding
from ce2t.modules.base import BaseModule
from ce2t.output.sanitization import terminal_safe

# How modules mark a warning among their result and progress lines.
WARNING_PREFIX = "[WARNING]: "

_STATUS_STYLES = {
    ExploitabilityStatus.EXPLOITABLE: "bold red",
    ExploitabilityStatus.NOT_EXPLOITABLE: "bold green",
    ExploitabilityStatus.UNKNOWN: "bold yellow",
}


class ConsoleRenderer:
    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def message(self, value: object, style: str | None = None) -> None:
        content = Text(terminal_safe(value))
        if style is not None:
            content.stylize(style)
        self.console.print(content)

    def copyable(self, value: object) -> None:
        """A line meant to be copied back into the shell, so the renderer never wraps it."""
        self.console.print(Text(terminal_safe(value)), soft_wrap=True)

    def error(self, value: object) -> None:
        self.message(f"[E] {value}", "red")

    def warning(self, value: object) -> None:
        self.message(f"[W] {value}", "yellow")

    def success(self, value: object) -> None:
        self.message(f"[S] {value}", "green")

    def progress(self, value: object) -> None:
        """A line of work in progress; a module may also report a warning this way."""
        text = str(value)
        if text.startswith(WARNING_PREFIX):
            self.warning(text.removeprefix(WARNING_PREFIX))
        else:
            self.message("\n".join(f"[*] {line}" for line in text.splitlines()))

    def print_modules(self, modules: tuple[BaseModule, ...]) -> None:
        table = Table("Module", "Description")
        for module in modules:
            table.add_row(Text(module.name), Text(terminal_safe(module.description)))
        self.console.print(table)

    def print_commands(self, rows: list[tuple[str, str]]) -> None:
        table = Table("Command", "Description")
        for name, description in rows:
            table.add_row(Text(name), Text(description))
        self.console.print(table)

    def print_loot(self, rows: list[tuple[str, str, str, str, str, str]]) -> None:
        table = Table("ID", "Kind", "Principal", "Module", "Created (UTC)", "File")
        for row in rows:
            table.add_row(*(Text(terminal_safe(cell), overflow="fold") for cell in row))
        self.console.print(table)

    def print_options(self, rows: list[tuple[str, str, str, str]]) -> None:
        table = Table("Name", "Value", "Required", "Description")
        for name, value, required, description in rows:
            table.add_row(Text(name), Text(terminal_safe(value)), Text(required), Text(description))
        self.console.print(table)

    def print_findings(self, findings: list[Finding] | tuple[Finding, ...]) -> None:
        table = Table("ID", "Severity", "ESC", "Affected object", "Current actor")
        for finding in findings:
            table.add_row(
                Text(finding.id),
                Text(finding.severity.upper()),
                Text(finding.esc_id),
                Text(terminal_safe(finding.affected_object)),
                Text(finding.exploitability.value),
            )
        self.console.print(table)

    def print_finding(self, finding: Finding) -> None:
        card = Table(box=box.SQUARE, show_lines=True, expand=True, padding=0)
        card.add_column(
            _cell(
                f"{finding.title}\nFinding ID: {finding.id}",
                style="bold",
                justify="center",
            )
        )

        summary = Table(box=box.SQUARE, show_header=False, show_edge=False, expand=True)
        summary.add_column(ratio=1)
        summary.add_column(ratio=1)
        status = Text("Exploitability Status: ")
        status.append(
            finding.exploitability.value, _STATUS_STYLES[finding.exploitability]
        )
        summary.add_row(
            Text(terminal_safe(f"Affected Component: {finding.affected_object}")), status
        )
        card.add_row(summary)

        card.add_row(_cell(finding.description))
        card.add_row(_cell("Evidence", style="bold", justify="center"))
        evidence_table = Table(box=box.SQUARE, show_edge=False, show_lines=True, expand=True)
        evidence_table.add_column("Object | Attribute", ratio=2)
        # Wide enough to keep one "Name (SID)" list entry per line on common terminals.
        evidence_table.add_column("Observed Value", ratio=5)
        evidence_table.add_column("Explanation", ratio=3)
        previous_explanation = None
        for evidence in finding.evidence:
            source = Text(terminal_safe(evidence.attribute_name), overflow="fold")
            if evidence.source_dn != finding.affected_reference:
                # Name the object only when the evidence comes from somewhere other than the
                # affected component, e.g. the target template of an ESC3 path.
                source.append(f"\non {terminal_safe(_leading_rdn(evidence.source_dn))}", "dim")
            # A rule with one row per principal repeats its explanation: say it once.
            explanation = (
                "Same as above."
                if evidence.explanation == previous_explanation
                else evidence.explanation
            )
            previous_explanation = evidence.explanation
            evidence_table.add_row(
                source,
                Text(terminal_safe(evidence.observed_value)),
                Text(terminal_safe(explanation)),
            )
        card.add_row(evidence_table)

        if finding.prerequisites:
            card.add_row(_cell("Prerequisites", style="bold", justify="center"))
            card.add_row(_cell("\n".join(f"• {item}" for item in finding.prerequisites)))

        card.add_row(_cell("Remediation", style="bold", justify="center"))
        card.add_row(_cell(finding.remediation))
        self.console.print(card)


def _cell(value: str, style: str = "", justify: JustifyMethod | None = None) -> Padding:
    return Padding(Text(terminal_safe(value), style=style, justify=justify), (0, 1))


def _leading_rdn(distinguished_name: str) -> str:
    """CN value of a DN, e.g. 'User' for 'CN=User,CN=Certificate Templates,...'."""
    return distinguished_name.split(",", 1)[0].split("=", 1)[-1]
