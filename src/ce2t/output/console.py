from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from ce2t.models import Finding
from ce2t.modules.base import BaseModule
from ce2t.output.sanitization import terminal_safe


class ConsoleRenderer:
    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def message(self, value: object, style: str | None = None) -> None:
        content = Text(terminal_safe(value))
        if style is not None:
            content.stylize(style)
        self.console.print(content)

    def print_modules(self, modules: tuple[BaseModule, ...]) -> None:
        table = Table("Module", "Description")
        for module in modules:
            table.add_row(Text(module.name), Text(terminal_safe(module.description)))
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
        self.message(f"{finding.id} — {finding.title}", "bold")
        self.message(f"Affected: {finding.affected_object}")
        self.message(f"Exploitability: {finding.exploitability.value}")
        self.message(finding.exploitability_reason)
        self.message(finding.description)
        for evidence in finding.evidence:
            self.message(
                f"- {evidence.attribute_name}: {evidence.observed_value} — {evidence.explanation}"
            )
