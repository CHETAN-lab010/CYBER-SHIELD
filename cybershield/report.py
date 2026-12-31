import html

def generate_html(data, output="security-report.html"):
    findings = data.get("findings", [])
    total = len(findings)
    passed = sum(f["status"] == "pass" for f in findings)
    warnings = sum(f["status"] == "warning" for f in findings)
    score = round(passed / total * 100) if total else 0

    rows = ""
    for f in findings:
        name = html.escape(str(f["name"]))
        details = html.escape(str(f["details"]))
        status = f["status"]
        rows += f"""
        <tr>
          <td>{name}</td>
          <td class="{status}">{status.upper()}</td>
          <td>{details}</td>
        </tr>
        """

    target = html.escape(str(data.get("target", "Unknown")))

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CYBER-SHIELD Report</title>
<style>
body{{background:#080d0b;color:#eaffef;font-family:Arial;padding:20px}}
main{{max-width:900px;margin:auto}}
.card{{background:#101b15;border:1px solid #205b3b;
border-radius:14px;padding:22px;margin:20px 0}}
h1,.score{{color:#39ff88}}
.score{{font-size:55px;font-weight:bold}}
table{{width:100%;border-collapse:collapse}}
td,th{{padding:12px;border-bottom:1px solid #285039;text-align:left}}
.pass{{color:#39ff88}}.warning{{color:#ffc857}}
@media(max-width:600px){{body{{padding:8px}}td,th{{padding:7px;font-size:12px}}}}
</style>
</head>
<body>
<main>
<h1>🛡 CYBER-SHIELD</h1>
<p>Website Security Audit Report</p>
<div class="card">
<h2>Target</h2><p>{target}</p>
<h2>Security score</h2>
<div class="score">{score}%</div>
<p>Passed: {passed} | Warnings: {warnings} | Total: {total}</p>
</div>
<div class="card">
<h2>Security findings</h2>
<table>
<tr><th>Check</th><th>Status</th><th>Details</th></tr>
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
