import html
from .severity import add_severity

def generate_html(data, output="security-report.html"):
    findings = add_severity(data.get("findings", []))

    total = len(findings)
    passed = sum(f.get("status") == "pass" for f in findings)
    warnings = sum(f.get("status") == "warning" for f in findings)
    score = round(passed / total * 100) if total else 0

    rows = ""

    for f in findings:
        name = html.escape(str(f.get("name", "Unknown")))
        details = html.escape(str(f.get("details", "")))
        status = html.escape(str(f.get("status", "unknown")).lower())
        severity = html.escape(str(f.get("severity", "MEDIUM")))

        rows += f"""
        <tr>
          <td>{name}</td>
          <td class="{status}">{status.upper()}</td>
          <td class="severity-{severity.lower()}">{severity}</td>
          <td>{details}</td>
        </tr>
        """


    tls = data.get("tls_certificate") or {}
    tls_section = ""
    if tls:
        tls_rows = ""
        for key, label in (
            ("hostname", "Hostname"),
            ("tls_version", "TLS Version"),
            ("issuer", "Issuer"),
            ("subject", "Subject"),
            ("not_before", "Valid From"),
            ("not_after", "Valid Until"),
            ("days_until_expiry", "Days Until Expiry"),
            ("status", "Certificate Status"),
        ):
            value = tls.get(key, "N/A")
            if isinstance(value, dict):
                value = ", ".join(f"{k}: {v}" for k, v in value.items())
            tls_rows += (
                f"<tr><td>{html.escape(label)}</td>"
                f"<td>{html.escape(str(value))}</td></tr>"
            )
        tls_section = (
            '<div class="card"><h2>TLS Certificate Intelligence</h2>'
            f'<table>{tls_rows}</table></div>'
        )

    target = html.escape(str(data.get("target", "Unknown")))

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CYBER-SHIELD Security Report</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;background:#080d0b;color:#eaffef;font-family:Arial;padding:20px}}
main{{max-width:1000px;margin:auto}}
h1{{color:#39ff88}}
.card{{background:#101b15;border:1px solid #205b3b;border-radius:14px;padding:22px;margin:20px 0}}
.score{{font-size:55px;font-weight:bold;color:#39ff88}}
table{{width:100%;border-collapse:collapse}}
td,th{{padding:12px;border-bottom:1px solid #285039;text-align:left}}
.pass,.severity-low{{color:#39ff88}}
.warning,.severity-medium{{color:#ffc857}}
.severity-high{{color:#ff6565;font-weight:bold}}
@media(max-width:600px){{body{{padding:8px}}td,th{{padding:7px;font-size:12px}}}}
</style>
</head>
<body>
<main>
<h1>🛡 CYBER-SHIELD</h1>
<p>Website Security Assessment</p>
<div class="card">
<h2>Target</h2><p>{target}</p>
<h2>Security score</h2>
<div class="score">{score}%</div>
<p>Passed: {passed} | Warnings: {warnings} | Total: {total}</p>
</div>
{tls_section}
<div class="card">
<h2>Security findings</h2>
<table>
<tr><th>Check</th><th>Status</th><th>Severity</th><th>Details</th></tr>
{rows}
</table>
</div>
<p>Passive assessment only. Findings require manual review.</p>
</main>
</body>
</html>"""

    with open(output, "w", encoding="utf-8") as file:
        file.write(page)

    return output
