import hashlib
import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _draw_header_footer(canvas, doc, classification: str):
    canvas.saveState()
    width, height = A4
    canvas.setFont("Helvetica-Bold", 8)
    canvas.setFillColor(colors.HexColor("#7f1d1d"))
    canvas.drawCentredString(width / 2, height - 24, classification)

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(
        40,
        20,
        f"Tactics Solutions Internal Security Auditor | Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
    )
    canvas.drawRightString(width - 40, 20, f"Page {doc.page}")
    canvas.restoreState()


def _p(text: object, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "")), style)


def _styled_table(data: list[list], col_widths: list[int], header_bg: str = "#0f172a") -> Table:
    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return table


def generate_a4_pdf(
    *,
    report_type: str,
    classification: str,
    scope_summary: str,
    scan_dates: str,
    tools_versions: list[str],
    coverage_gaps: list[str],
    findings: list[dict],
    posture_summary: str | None = None,
    metrics: dict | None = None,
    asset_summaries: list[dict] | None = None,
    scan_summaries: list[dict] | None = None,
    decisions_needed: list[str] | None = None,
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
        title=f"Tactics Solutions Security Audit Report - {report_type}",
    )
    styles = getSampleStyleSheet()
    cell_style = ParagraphStyle("Cell", parent=styles["Normal"], fontSize=8, leading=10)
    cell_bold = ParagraphStyle("CellBold", parent=cell_style, fontName="Helvetica-Bold")
    callout_style = ParagraphStyle(
        "Callout",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        backColor=colors.HexColor("#f1f5f9"),
        borderColor=colors.HexColor("#0f172a"),
        borderWidth=1,
        borderPadding=8,
    )
    story = []

    titles = {
        "executive": "Executive Summary Security Report",
        "technical": "Technical Vulnerability Report",
        "system_owner": "System Owner Remediation Report",
        "fix_progress": "Fix Progress & SLA Report",
    }
    report_title = titles.get(report_type, "Security Audit Report")

    # Cover / Contents Page
    story.append(Paragraph("Tactics Solutions Internal Security Auditor", styles["Heading3"]))
    story.append(Paragraph(report_title, styles["Title"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph(f"<b>Classification:</b> {escape(classification)}", styles["Normal"]))
    story.append(Paragraph(f"<b>Scope:</b> {escape(scope_summary)}", styles["Normal"]))
    story.append(Paragraph(f"<b>Scan Dates:</b> {escape(scan_dates)}", styles["Normal"]))
    story.append(Paragraph(f"<b>Tools &amp; Versions:</b> {escape(', '.join(tools_versions))}", styles["Normal"]))
    story.append(Spacer(1, 18))
    story.append(Paragraph("Table of Contents", styles["Heading2"]))
    story.append(Paragraph("1. Overall Risk Posture, Key Metrics &amp; Decisions Needed", styles["Normal"]))
    story.append(Paragraph("2. Asset Coverage, Scan Activity &amp; Coverage Gaps", styles["Normal"]))
    story.append(Paragraph("3. Key Risks &amp; Prioritised Findings", styles["Normal"]))
    story.append(Paragraph("4. Limitations &amp; Methodology", styles["Normal"]))
    story.append(PageBreak())

    # Section 1: Overall Posture, Key Metrics & Decisions Needed
    story.append(Paragraph("1. Overall Risk Posture, Key Metrics &amp; Decisions Needed", styles["Heading1"]))
    if posture_summary:
        story.append(Paragraph(f"<b>Overall Posture:</b> {escape(posture_summary)}", callout_style))
        story.append(Spacer(1, 10))

    m = metrics or {}
    sev = m.get("severity_counts", {})
    kpi_rows = [
        [_p("Metric", cell_bold), _p("Value", cell_bold), _p("Metric", cell_bold), _p("Value", cell_bold)],
        [
            _p("Assets in Scope", cell_style),
            _p(m.get("total_assets", 0), cell_bold),
            _p("Open Tracked Findings", cell_style),
            _p(m.get("open_findings", len(findings)), cell_bold),
        ],
        [
            _p("Assets Fully Scanned", cell_style),
            _p(m.get("scanned_assets", 0), cell_bold),
            _p("Critical / High Open", cell_style),
            _p(f"{sev.get('critical', 0)} Critical / {sev.get('high', 0)} High", cell_bold),
        ],
        [
            _p("Assets Unscanned / Incomplete", cell_style),
            _p(m.get("unscanned_or_partial_assets", len(coverage_gaps)), cell_bold),
            _p("Medium / Low Open", cell_style),
            _p(f"{sev.get('medium', 0)} Medium / {sev.get('low', 0)} Low", cell_bold),
        ],
        [
            _p("Completed / Failed Scans", cell_style),
            _p(f"{m.get('completed_scans', 0)} completed / {m.get('failed_scans', 0)} failed", cell_bold),
            _p("Overdue / Risk Accepted", cell_style),
            _p(f"{m.get('overdue_findings', 0)} overdue / {m.get('risk_accepted', 0)} accepted", cell_bold),
        ],
        [
            _p("Scan-Detected Findings (DefectDojo)", cell_style),
            _p(m.get("scan_findings_total", 0), cell_bold),
            _p("Verified Closed", cell_style),
            _p(m.get("verified_closed", 0), cell_bold),
        ],
    ]
    story.append(_styled_table(kpi_rows, [145, 110, 145, 115]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>Decisions &amp; Actions Needed:</b>", styles["Heading3"]))
    for dec in decisions_needed or ["No immediate management escalations recorded."]:
        story.append(Paragraph(f"• {escape(dec)}", styles["Normal"]))
    story.append(Spacer(1, 14))

    # Section 2: Asset Coverage & Scan Activity
    story.append(Paragraph("2. Asset Coverage, Scan Activity &amp; Coverage Gaps", styles["Heading1"]))
    if asset_summaries:
        asset_rows = [
            [
                _p("Asset", cell_bold),
                _p("Target", cell_bold),
                _p("Criticality", cell_bold),
                _p("Coverage", cell_bold),
                _p("Tests Completed", cell_bold),
                _p("Findings", cell_bold),
            ]
        ]
        for a in asset_summaries:
            asset_rows.append(
                [
                    _p(a.get("name", ""), cell_style),
                    _p(a.get("target", ""), cell_style),
                    _p(str(a.get("criticality", "")).upper(), cell_style),
                    _p(a.get("coverage_label", ""), cell_style),
                    _p(", ".join(a.get("completed_tests", [])) or "None", cell_style),
                    _p(a.get("findings_detected", 0), cell_style),
                ]
            )
        story.append(_styled_table(asset_rows, [95, 100, 58, 82, 130, 50]))
        story.append(Spacer(1, 10))

    if scan_summaries:
        story.append(Paragraph("<b>Recent Scan Runs:</b>", styles["Heading3"]))
        scan_rows = [
            [
                _p("Asset", cell_bold),
                _p("Test / Scanner", cell_bold),
                _p("Status", cell_bold),
                _p("Findings", cell_bold),
                _p("DefectDojo ID", cell_bold),
                _p("Date (UTC)", cell_bold),
            ]
        ]
        for s in scan_summaries[:20]:
            scan_rows.append(
                [
                    _p(s.get("asset_name", ""), cell_style),
                    _p(s.get("scan_type", ""), cell_style),
                    _p(s.get("status", ""), cell_style),
                    _p(s.get("findings_count", "-"), cell_style),
                    _p(s.get("defectdojo_test_id", "-"), cell_style),
                    _p(str(s.get("date", ""))[:16], cell_style),
                ]
            )
        story.append(_styled_table(scan_rows, [105, 95, 65, 55, 70, 125]))
        story.append(Spacer(1, 10))

    story.append(Paragraph("<b>Coverage Gaps:</b>", styles["Heading3"]))
    for gap in coverage_gaps or ["None — all scoped assets have completed scans."]:
        story.append(Paragraph(f"• {escape(gap)}", styles["Normal"]))
    story.append(Spacer(1, 14))

    # Section 3: Findings Table with repeated headers (repeatRows=1)
    story.append(Paragraph("3. Key Risks &amp; Prioritised Findings", styles["Heading1"]))
    table_data = [
        [
            _p("Title", cell_bold),
            _p("Severity", cell_bold),
            _p("Status", cell_bold),
            _p("Priority", cell_bold),
            _p("Due Date", cell_bold),
        ]
    ]
    for f in findings:
        table_data.append(
            [
                _p(f.get("title", ""), cell_style),
                _p(str(f.get("severity", "")).upper(), cell_style),
                _p(f.get("status", ""), cell_style),
                _p(f"{f.get('priority_score', 0):.1f}", cell_style),
                _p(str(f.get("due_date", ""))[:10] or "-", cell_style),
            ]
        )
    if len(table_data) == 1:
        empty_msg = (
            f"No tracked findings in workflow yet ({m.get('scan_findings_total', 0)} scan-detected findings in DefectDojo)."
            if m.get("scan_findings_total", 0) > 0
            else "No findings in selected scope"
        )
        table_data.append([_p(empty_msg, cell_style), _p("-", cell_style), _p("-", cell_style), _p("-", cell_style), _p("-", cell_style)])

    story.append(_styled_table(table_data, [195, 65, 115, 55, 85]))
    story.append(PageBreak())

    # Section 4: Limitations
    story.append(Paragraph("4. Limitations &amp; Methodology", styles["Heading1"]))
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
