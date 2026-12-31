def classify_finding(finding):
    name = finding.get("name", "").lower()
    status = finding.get("status", "").lower()

    if status == "pass":
        return "LOW"

    severity_map = {
        "https": "HIGH",
        "tls certificate": "HIGH",
        "csp": "MEDIUM",
        "hsts": "MEDIUM",
        "frame protection": "MEDIUM",
        "mime protection": "LOW",
        "referrer policy": "LOW",
        "permissions policy": "LOW",
    }

    return severity_map.get(name, "MEDIUM")


def add_severity(findings):
    results = []

    for finding in findings:
        item = dict(finding)
        item["severity"] = classify_finding(item)
        results.append(item)

    return results
