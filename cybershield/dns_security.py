"""Passive DNS security configuration analysis."""

import re


def analyze_dns_security(dns_data: dict) -> dict:
    records = dns_data.get("records", {})
    findings = []

    spf_records = records.get("SPF", [])
    dmarc_records = records.get("DMARC", [])
    mx_records = records.get("MX", [])

    score = 100

    # SPF validation
    if not spf_records:
        findings.append({
            "check": "SPF",
            "severity": "MEDIUM",
            "message": "No SPF record detected."
        })
        score -= 15
    else:
        spf = " ".join(spf_records).strip('"')

        if not spf.startswith("v=spf1"):
            findings.append({
                "check": "SPF",
                "severity": "MEDIUM",
                "message": "SPF version or syntax appears invalid."
            })
            score -= 15
        elif not re.search(r"(?:^|\s)[~?-]?all(?:\s|$)", spf):
            findings.append({
                "check": "SPF",
                "severity": "LOW",
                "message": "SPF policy has no recognized all mechanism."
            })
            score -= 5
        else:
            findings.append({
                "check": "SPF",
                "severity": "INFO",
                "message": "SPF record detected with an all mechanism."
            })

    # DMARC validation
    if not dmarc_records:
        findings.append({
            "check": "DMARC",
            "severity": "MEDIUM",
            "message": "No DMARC record detected."
        })
        score -= 15
    else:
        dmarc = " ".join(dmarc_records).strip('"')
        policy = re.search(r"(?:^|;)\s*p=(none|quarantine|reject)\b", dmarc, re.I)

        if not dmarc.lower().startswith("v=dmarc1"):
            findings.append({
                "check": "DMARC",
                "severity": "MEDIUM",
                "message": "DMARC version or syntax appears invalid."
            })
            score -= 15
        elif not policy:
            findings.append({
                "check": "DMARC",
                "severity": "MEDIUM",
                "message": "DMARC policy is missing or unrecognized."
            })
            score -= 15
        elif policy.group(1).lower() == "none":
            findings.append({
                "check": "DMARC",
                "severity": "LOW",
                "message": "DMARC monitoring policy detected."
            })
            score -= 5
        else:
            findings.append({
                "check": "DMARC",
                "severity": "INFO",
                "message": f"DMARC {policy.group(1)} policy detected."
            })

    if not mx_records:
        findings.append({
            "check": "MX",
            "severity": "INFO",
            "message": "No MX record detected."
        })

    score = max(0, min(100, score))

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
