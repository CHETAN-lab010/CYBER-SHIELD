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
