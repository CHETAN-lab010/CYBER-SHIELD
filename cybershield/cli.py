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
from .recommendations import generate_dns_recommendations
from .history import save_result
from .config import validate_timeout


def main():
    parser = argparse.ArgumentParser(
        description="CYBER-SHIELD Website Security Auditor"
    )
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--dns", action="store_true", help="Check public DNS resolution")
    parser.add_argument("--history", action="store_true", help="Save this audit locally")
    parser.add_argument("--json", dest="json_file")
    parser.add_argument("--html", nargs="?", const="security-report.html")
    parser.add_argument("--pdf", nargs="?", const="security-report.pdf")
    args = parser.parse_args()

    try:
        args.timeout = validate_timeout(args.timeout)
    except ValueError as exc:
        parser.error(str(exc))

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

    if args.dns:
        hostname = urlsplit(normalize_url(args.url)).hostname
        dns_result = check_dns(hostname)
        dns_security = analyze_dns_security(dns_result)
        recommendations = generate_dns_recommendations(dns_security)

        result["dns"] = dns_result
        result["dns_security"] = dns_security
        result["dns_recommendations"] = recommendations


    show_results(result)

    if args.json_file:
        with open(args.json_file, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=2)
        print("JSON saved:", args.json_file)

    if args.html:
        print("HTML saved:", generate_html(result, args.html))

    if args.pdf:
        print("PDF saved:", generate_pdf(result, args.pdf))

    if args.history:
        print("History saved:", save_result(result))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
