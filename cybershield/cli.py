import argparse
import json
from .auditor import audit
from .report import generate_html
from .pdf_report import generate_pdf
from .dashboard import show_banner, show_results
from rich.progress import Progress, SpinnerColumn, TextColumn
from urllib.parse import urlsplit
from .auditor import normalize_url
from .dns_check import check_dns
from .dns_security import analyze_dns_security


def main():
    parser = argparse.ArgumentParser(
        description="CYBER-SHIELD Website Security Auditor"
    )
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--dns", action="store_true", help="Check public DNS resolution")
    parser.add_argument("--json", dest="json_file")
    parser.add_argument("--html", nargs="?", const="security-report.html")
    parser.add_argument("--pdf", nargs="?", const="security-report.pdf")
    args = parser.parse_args()

    if not 0 < args.timeout <= 60:
        parser.error("Timeout must be between 0 and 60 seconds")

    show_banner()

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold green]Running passive security audit...")
    ) as progress:
        progress.add_task("scan", total=None)
        result = audit(args.url, args.timeout)

    if result.get("status") == "error":
        from rich.console import Console
        Console().print(f"[bold red]ERROR: {result.get('error')}[/bold red]")
        return 1

    show_results(result)

    if args.dns:
        hostname = urlsplit(normalize_url(args.url)).hostname
        dns_result = check_dns(hostname)
        dns_security = analyze_dns_security(dns_result)

        result["dns"] = dns_result
        result["dns_security"] = dns_security

        from rich.console import Console
        console = Console()
        console.print()
        console.print("[bold cyan]DNS Analysis[/bold cyan]")
        console.print(dns_result)
        console.print()
        console.print("[bold cyan]DNS Security Score[/bold cyan]")
        console.print(f"Score: {dns_security['score']}/100")
        console.print(f"Grade: {dns_security['grade']}")
        console.print(dns_security["findings"])

    if args.json_file:
        with open(args.json_file, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=2)
        print("JSON saved:", args.json_file)

    if args.html:
        print("HTML saved:", generate_html(result, args.html))

    if args.pdf:
        print("PDF saved:", generate_pdf(result, args.pdf))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
