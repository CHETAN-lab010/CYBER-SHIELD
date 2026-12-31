from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from .auditor import audit
from .dashboard import show_results
from .report import generate_html
from .pdf_report import generate_pdf

console = Console()


def run_menu():
    while True:
        console.clear()
        console.print(Panel.fit(
            "[bold green]🛡 CYBER-SHIELD[/bold green]\n"
            "[white]Interactive Security Console[/white]",
            border_style="green"
        ))

        table = Table(show_header=False, border_style="green")
        table.add_row("1", "Website Security Scan")
        table.add_row("2", "Generate HTML Report")
        table.add_row("3", "Generate PDF Report")
        table.add_row("4", "Exit")
        console.print(table)

        choice = Prompt.ask("Select option", choices=["1", "2", "3", "4"])

        if choice == "4":
            console.print("[green]Goodbye![/green]")
            break

        if choice in ("1", "2", "3"):
            url = Prompt.ask("Enter your own or authorized website URL")

            console.print("[yellow]Running passive audit...[/yellow]")
            result = audit(url, 10)

            if result.get("status") == "error":
                console.print(f"[red]Error: {result.get('error')}[/red]")
                Prompt.ask("Press Enter to continue", default="")
                continue

            show_results(result)

            if choice == "2":
                path = generate_html(result)
                console.print(f"[green]HTML saved: {path}[/green]")

            elif choice == "3":
                path = generate_pdf(result)
                console.print(f"[green]PDF saved: {path}[/green]")

            Prompt.ask("Press Enter to continue", default="")


if __name__ == "__main__":
    run_menu()
