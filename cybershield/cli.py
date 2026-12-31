import argparse
import json
from .auditor import audit
from .report import generate_html
from .dashboard import show_banner, show_results

def main():
    parser = argparse.ArgumentParser(
        description="CYBER-SHIELD Website Security Auditor"
    )
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--json", dest="json_file")
    parser.add_argument(
        "--html", nargs="?", const="security-report.html",
        dest="html_file"
    )
    args = parser.parse_args()

    if not 0 < args.timeout <= 60:
        parser.error("Timeout must be between 0 and 60 seconds")

    show_banner()
    result = audit(args.url, args.timeout)

    if result.get("status") == "error":
        from rich.console import Console
        Console().print(f"[bold red]ERROR:[/bold red] {result.get('error')}")
        return 1

    show_results(result)

    if args.json_file:
        with open(args.json_file, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=2)
        print("JSON saved:", args.json_file)

    if args.html_file:
        path = generate_html(result, args.html_file)
        print("HTML report saved:", path)

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
