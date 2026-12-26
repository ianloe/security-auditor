import hashlib
import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _draw_header_footer(canvas, doc, classification: str):
    canvas.saveState()
    width, height = A4
    canvas.setFont("Helvetica-Bold", 8)
    canvas.setFillColor(colors.HexColor("#7f1d1d"))
    canvas.drawCentredString(width / 2, height - 24, classification)

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(40, 20, f"Internal Security Auditor | Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    canvas.drawRightString(width - 40, 20, f"Page {doc.page}")
    canvas.restoreState()


def generate_a4_pdf(
    *,
    report_type: str,
    classification: str,
    scope_summary: str,
    scan_dates: str,
    tools_versions: list[str],
    coverage_gaps: list[str],
    findings: list[dict],
) -> tuple[bytes, str]:
    """
    Generate an A4 portrait PDF with TOC, classification label, repeated table headers,
    page numbers, and full scope/coverage/limitations disclosure. Returns (pdf_bytes, sha256_hex).
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=40,
        rightMargin=40,
        topMargin=48,
        bottomMargin=40,
        title=f"Security Audit Report - {report_type}",
    )
    styles = getSampleStyleSheet()
    story = []

    titles = {
        "executive": "Executive Summary Security Report",
        "technical": "Technical Vulnerability Report",
        "system_owner": "System Owner Remediation Report",
        "fix_progress": "Fix Progress & SLA Report",
    }
    report_title = titles.get(report_type, "Security Audit Report")

    # Cover / Contents Page
    story.append(Paragraph(report_title, styles["Title"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph(f"<b>Classification:</b> {classification}", styles["Normal"]))
    story.append(Paragraph(f"<b>Scope:</b> {scope_summary}", styles["Normal"]))
    story.append(Paragraph(f"<b>Scan Dates:</b> {scan_dates}", styles["Normal"]))
    story.append(Paragraph(f"<b>Tools & Versions:</b> {', '.join(tools_versions)}", styles["Normal"]))
    story.append(Spacer(1, 18))
    story.append(Paragraph("Table of Contents", styles["Heading2"]))
    story.append(Paragraph("1. Posture, Scope & Coverage Gaps", styles["Normal"]))
    story.append(Paragraph("2. Findings & Prioritised Actions", styles["Normal"]))
    story.append(Paragraph("3. Limitations & Methodology", styles["Normal"]))
    story.append(PageBreak())

    # Section 1: Posture & Coverage Gaps
    story.append(Paragraph("1. Posture, Scope & Coverage Gaps", styles["Heading1"]))
    story.append(Paragraph(f"Total Findings in Report: {len(findings)}", styles["Normal"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph("<b>Coverage Gaps:</b>", styles["Normal"]))
    for gap in coverage_gaps or ["None — all scoped assets scanned."]:
        story.append(Paragraph(f"• {gap}", styles["Normal"]))
    story.append(Spacer(1, 14))

    # Section 2: Findings Table with repeated headers (repeatRows=1)
    story.append(Paragraph("2. Findings & Prioritised Actions", styles["Heading1"]))
    table_data = [["Title", "Severity", "Status", "Priority", "Due Date"]]
    for f in findings:
        table_data.append(
            [
                str(f.get("title", ""))[:45],
                str(f.get("severity", "")).upper(),
                str(f.get("status", "")),
                f"{f.get('priority_score', 0):.1f}",
                str(f.get("due_date", ""))[:10],
            ]
        )
    if len(table_data) == 1:
        table_data.append(["No findings in selected scope", "-", "-", "-", "-"])

    table = Table(table_data, colWidths=[190, 65, 115, 55, 80], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(table)
    story.append(PageBreak())

    # Section 3: Limitations
    story.append(Paragraph("3. Limitations & Methodology", styles["Heading1"]))
    story.append(
        Paragraph(
            "Automated scans run in non-intrusive mode by default and reflect point-in-time state. "
            "Findings marked 'AI-reported, unverified' require auditor confirmation. Unscanned or failed "
            "assets are explicitly listed as coverage gaps and are never reported as healthy.",
            styles["Normal"],
        )
    )

    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_header_footer(c, d, classification),
        onLaterPages=lambda c, d: _draw_header_footer(c, d, classification),
    )
    pdf_bytes = buf.getvalue()
    sha256_hex = hashlib.sha256(pdf_bytes).hexdigest()
    return pdf_bytes, sha256_hex
