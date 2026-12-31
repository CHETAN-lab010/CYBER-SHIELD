import argparse
import json
from .auditor import audit

def main():
    parser = argparse.ArgumentParser(description="CYBER-SHIELD Website Security Auditor")
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--json", dest="json_file")
    args = parser.parse_args()

    if not 0 < args.timeout <= 60:
        parser.error("Timeout must be between 0 and 60 seconds")

    result = audit(args.url, args.timeout)

    print("\n🛡️ CYBER-SHIELD v1.0.0")
    print("Target:", result["target"])
    if result["status"] == "error":
        print("ERROR:", result["error"])
        return 1

    for finding in result["findings"]:
        icon = "✓" if finding["status"] == "pass" else "!"
        print(f"[{icon}] {finding['name']}: {finding['details']}")

    print("\nSUMMARY:", result["summary"])

    if args.json_file:
        with open(args.json_file, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=2)
        print("Report saved:", args.json_file)

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
