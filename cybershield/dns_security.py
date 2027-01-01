"""Passive DNS security configuration analysis."""


def analyze_dns_security(dns_data: dict) -> dict:
    records = dns_data.get("records", {})
    findings = []

    spf = records.get("SPF", [])
    dmarc = records.get("DMARC", [])
    mx = records.get("MX", [])

    if not spf:
        findings.append({
            "check": "SPF",
            "severity": "MEDIUM",
            "message": "No SPF record detected."
        })

    if not dmarc:
        findings.append({
            "check": "DMARC",
            "severity": "MEDIUM",
            "message": "No DMARC record detected."
        })
    else:
        policy = " ".join(dmarc).lower()

        if "p=none" in policy:
            findings.append({
                "check": "DMARC",
                "severity": "LOW",
                "message": "DMARC monitoring policy detected."
            })
        elif "p=reject" in policy:
            findings.append({
                "check": "DMARC",
                "severity": "INFO",
                "message": "DMARC reject policy detected."
            })
        elif "p=quarantine" in policy:
            findings.append({
                "check": "DMARC",
                "severity": "INFO",
                "message": "DMARC quarantine policy detected."
            })

    if not mx:
        findings.append({
            "check": "MX",
            "severity": "INFO",
            "message": "No MX record detected."
        })

    weights = {"HIGH": 25, "MEDIUM": 15, "LOW": 5, "INFO": 0}
    deductions = sum(weights.get(item["severity"], 0) for item in findings)

    score = max(0, 100 - deductions)

    return {
        "score": score,
        "grade": (
            "A" if score >= 90 else
            "B" if score >= 75 else
            "C" if score >= 60 else
            "D"
        ),
        "findings": findings
    }
