from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from .severity import add_severity


def generate_pdf(data, output="security-report.pdf"):
    findings = add_severity(data.get("findings", []))

    total = len(findings)
    passed = sum(f.get("status") == "pass" for f in findings)
    warnings = sum(f.get("status") == "warning" for f in findings)
    score = round(passed / total * 100) if total else 0

    doc = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ShieldTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#16834a"),
        fontSize=24,
        spaceAfter=12
    ))

    story = [
        Paragraph("CYBER-SHIELD", styles["ShieldTitle"]),
        Paragraph("Website Security Assessment Report", styles["Heading2"]),
        Spacer(1, 12),
        Paragraph(
            f"<b>Target:</b> {escape(str(data.get('target', 'Unknown')))}",
            styles["BodyText"]
        ),
        Spacer(1, 12),
        Paragraph(f"<b>Security Score: {score}%</b>", styles["Heading1"]),
        Paragraph(
            f"Passed: {passed} | Warnings: {warnings} | Total: {total}",
            styles["BodyText"]
        ),
        Spacer(1, 20),
        Paragraph("Security Findings", styles["Heading2"])
    ]

    dns_security = data.get("dns_security", {})
    dns_score = dns_security.get("score")

    if dns_score is not None:
        story.extend([
            Spacer(1, 18),
            Paragraph("DNS Security Intelligence", styles["Heading2"]),
            Paragraph(
                f"<b>DNS Security Score: {dns_score}/100</b>",
                styles["Heading1"]
            ),
            Paragraph(
                f"<b>DNS Security Grade:</b> {escape(str(dns_security.get('grade', 'N/A')))}",
                styles["BodyText"]
            )
        ])

        dns_rows = [["CHECK", "SEVERITY", "DETAILS"]]
        for item in dns_security.get("findings", []):
            dns_rows.append([
                escape(str(item.get("check", "Unknown"))),
                escape(str(item.get("severity", "INFO"))),
                Paragraph(
                    escape(str(item.get("message", ""))),
                    styles["BodyText"]
                )
            ])

        dns_table = Table(
            dns_rows,
            colWidths=[35*mm, 30*mm, 102*mm],
            repeatRows=1
        )
        dns_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#153d29")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 7)
        ]))
        story.extend([dns_table, Spacer(1, 18)])


    tls = data.get("tls_certificate") or {}
    if tls:
        story.extend([
            Spacer(1, 18),
            Paragraph("TLS Certificate Intelligence", styles["Heading2"]),
        ])
        tls_rows = [["FIELD", "VALUE"]]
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
            tls_rows.append([
                escape(label),
                Paragraph(escape(str(value)), styles["BodyText"])
            ])
        tls_table = Table(tls_rows, colWidths=[40*mm, 120*mm], repeatRows=1)
        tls_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#153d29")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 7),
        ]))
        story.extend([tls_table, Spacer(1, 18)])

    table_data = [["CHECK", "STATUS", "SEVERITY", "DETAILS"]]

    for finding in findings:
        table_data.append([
            Paragraph(escape(str(finding.get("name", "Unknown"))), styles["BodyText"]),
            str(finding.get("status", "unknown")).upper(),
            str(finding.get("severity", "MEDIUM")),
            Paragraph(escape(str(finding.get("details", ""))), styles["BodyText"])
        ])

    table = Table(
        table_data,
        colWidths=[35*mm, 22*mm, 25*mm, 85*mm],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#153d29")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#edf5ef")]),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    story.extend([
        table,
        Spacer(1, 20),
        Paragraph(
            "Passive assessment only. Findings require manual review.",
            styles["Italic"]
        )
    ])

    doc.build(story)
    return output
