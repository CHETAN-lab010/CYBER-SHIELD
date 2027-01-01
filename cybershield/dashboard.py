from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box
from .severity import add_severity

console = Console()


def show_banner():
    console.print(
        Panel.fit(
            "[bold green]🛡 CYBER-SHIELD v5.0[/bold green]\n"
            "[white]Professional Security Dashboard[/white]\n"
            "[dim]Passive Website & DNS Security Assessment[/dim]",
            border_style="bright_green"
        )
    )


def score_bar(score):
    score = max(0, min(100, int(score)))
    filled = score // 10
    return (
        f"[green]{'█' * filled}[/green]"
        f"[dim]{'░' * (10 - filled)}[/dim] "
        f"[bold]{score}/100[/bold]"
    )


def show_results(result):
    findings = add_severity(result.get("findings", []))

    passed = sum(f.get("status") == "pass" for f in findings)
    warnings = sum(f.get("status") == "warning" for f in findings)
    total = len(findings)
    score = round(passed / total * 100) if total else 0

    table = Table(
        title="WEBSITE SECURITY ANALYSIS",
        box=box.ROUNDED,
        border_style="bright_green",
        header_style="bold cyan"
    )

    table.add_column("CHECK", style="white")
    table.add_column("STATUS", justify="center")
    table.add_column("SEVERITY", justify="center")
    table.add_column("DETAILS")

    colors = {
        "HIGH": "bold red",
        "MEDIUM": "yellow",
        "LOW": "green",
        "INFO": "cyan"
    }

    for finding in findings:
        status = finding.get("status", "unknown")
        severity = finding.get("severity", "INFO")
        color = colors.get(severity, "white")
        status_color = "green" if status == "pass" else "yellow"

        table.add_row(
            str(finding.get("name", "Unknown")),
            f"[{status_color}]{status.upper()}[/{status_color}]",
            f"[{color}]{severity}[/{color}]",
            str(finding.get("details", ""))
        )

    console.print(table)

    summary = Table.grid(padding=(0, 2))
    summary.add_column()
    summary.add_column()

    summary.add_row("Website Score", score_bar(score))
    summary.add_row(
        "Passed / Warnings",
        f"[green]{passed}[/green] / [yellow]{warnings}[/yellow]"
    )
    summary.add_row("Total Checks", str(total))

    console.print(
        Panel(summary, title="WEBSITE SECURITY SUMMARY",
              border_style="green")
    )

    dns = result.get("dns_security")

    if dns:
        dns_score = dns.get("score", 0)
        dns_grade = dns.get("grade", "N/A")

        dns_table = Table(
            title="DNS SECURITY INTELLIGENCE",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold cyan"
        )

        dns_table.add_column("CHECK")
        dns_table.add_column("SEVERITY", justify="center")
        dns_table.add_column("DETAILS")

        for item in dns.get("findings", []):
            severity = item.get("severity", "INFO")
            color = colors.get(severity, "white")

            dns_table.add_row(
                str(item.get("check", "Unknown")),
                f"[{color}]{severity}[/{color}]",
                str(item.get("message", ""))
            )

        dns_summary = Table.grid(padding=(0, 2))
        dns_summary.add_column()
        dns_summary.add_column()

        dns_summary.add_row("DNS Score", score_bar(dns_score))
        dns_summary.add_row("DNS Grade", f"[bold cyan]{dns_grade}[/bold cyan]")

        console.print(
            Panel(dns_summary, title="DNS SECURITY SCORE",
                  border_style="cyan")
        )

        if dns_table.row_count:
            console.print(dns_table)

        recommendations = result.get("dns_recommendations", [])

        rec_table = Table(
            title="DNS SECURITY RECOMMENDATIONS",
            box=box.ROUNDED,
            border_style="bright_magenta",
            header_style="bold magenta"
        )

        rec_table.add_column("CHECK")
        rec_table.add_column("PRIORITY", justify="center")
        rec_table.add_column("RECOMMENDED ACTION")

        priority_colors = {
            "MEDIUM": "yellow",
            "LOW": "green",
            "INFO": "cyan"
        }

        for item in recommendations:
            priority = item.get("priority", "INFO")
            color = priority_colors.get(priority, "white")

            rec_table.add_row(
                str(item.get("check", "Unknown")),
                f"[{color}]{priority}[/{color}]",
                str(item.get("recommendation", ""))
            )

        if recommendations:
            console.print(rec_table)
        else:
            console.print(
                Panel(
                    "[green]No DNS recommendations generated.[/green]",
                    title="DNS SECURITY RECOMMENDATIONS",
                    border_style="green"
                )
            )

    console.print(
        "[dim]Passive assessment only. Findings require manual review.[/dim]"
    )
