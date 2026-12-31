from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box
from .severity import add_severity

console = Console()

def show_banner():
    console.print(
        Panel.fit(
            "[bold green]🛡 CYBER-SHIELD[/bold green]\n"
            "[white]Premium Website Security Auditor[/white]\n"
            "[dim]Passive Security Assessment[/dim]",
            border_style="green"
        )
    )

def show_results(result):
    findings = add_severity(result.get("findings", []))

    passed = sum(f.get("status") == "pass" for f in findings)
    warnings = sum(f.get("status") == "warning" for f in findings)
    total = len(findings)
    score = round(passed / total * 100) if total else 0

    table = Table(
        title="SECURITY SCAN RESULTS",
        box=box.ROUNDED,
        border_style="green",
        header_style="bold cyan"
    )
    table.add_column("CHECK", style="white")
    table.add_column("STATUS", justify="center")
    table.add_column("SEVERITY", justify="center")
    table.add_column("DETAILS")

    colors = {
        "HIGH": "bold red",
        "MEDIUM": "yellow",
        "LOW": "green"
    }

    for finding in findings:
        status = finding.get("status", "unknown")
        severity = finding["severity"]
        color = colors.get(severity, "white")
        status_color = "green" if status == "pass" else "yellow"

        table.add_row(
            str(finding.get("name", "Unknown")),
            f"[{status_color}]{status.upper()}[/{status_color}]",
            f"[{color}]{severity}[/{color}]",
            str(finding.get("details", ""))
        )

    console.print(table)
    console.print(
        Panel(
            f"[bold green]SCORE: {score}%[/bold green]\n"
            f"[green]Passed: {passed}[/green]  "
            f"[yellow]Warnings: {warnings}[/yellow]  "
            f"Total: {total}",
            title="SECURITY SUMMARY",
            border_style="green"
        )
    )
