from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import record_audit
from app.database import get_db
from app.deps import get_current_user, require_roles
from app.models import Asset, FindingStatus, FindingTracking, GeneratedReport, ScanRun, User, UserRole
from app.pdf_reports import generate_a4_pdf

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])

VALID_REPORT_TYPES = {"executive", "technical", "system_owner", "fix_progress"}


class ReportGenerateRequest(BaseModel):
    report_type: str
    classification: str = "INTERNAL - CONFIDENTIAL"
    owner_id: str | None = None


@router.post("/generate", status_code=status.HTTP_201_CREATED)
async def generate_report(
    body: ReportGenerateRequest,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR, UserRole.SYSTEM_OWNER)),
    db: AsyncSession = Depends(get_db),
):
    if body.report_type not in VALID_REPORT_TYPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid report_type")

    owner_filter = actor.id if actor.role == UserRole.SYSTEM_OWNER.value else body.owner_id

    asset_stmt = select(Asset)
    if owner_filter:
        asset_stmt = asset_stmt.where(Asset.owner_id == owner_filter)
    assets = list((await db.execute(asset_stmt)).scalars().all())
    asset_ids = [a.id for a in assets]

    finding_stmt = select(FindingTracking)
    if asset_ids:
        finding_stmt = finding_stmt.where(FindingTracking.asset_id.in_(asset_ids))
    elif owner_filter:
        finding_stmt = finding_stmt.where(FindingTracking.asset_id == "__none__")

    all_findings = list(
        (await db.execute(finding_stmt.order_by(FindingTracking.priority_score.desc()))).scalars().all()
    )
    findings = all_findings

    now = datetime.now(timezone.utc)
    if body.report_type == "fix_progress":
        findings = [
            f
            for f in all_findings
            if f.status
            in {
                FindingStatus.VERIFIED_CLOSED.value,
                FindingStatus.RISK_ACCEPTED.value,
            }
            or f.is_regression
            or (f.due_date and f.due_date.replace(tzinfo=timezone.utc) < now)
        ]

    # Scans & Coverage
    scan_stmt = select(ScanRun).order_by(ScanRun.created_at.desc())
    if asset_ids:
        scan_stmt = scan_stmt.where(ScanRun.asset_id.in_(asset_ids))
    elif owner_filter:
        scan_stmt = scan_stmt.where(ScanRun.asset_id == "__none__")
    scans = list((await db.execute(scan_stmt)).scalars().all())

    asset_by_id = {a.id: a for a in assets}
    completed_types_by_asset: dict[str, set[str]] = {}
    findings_by_asset_scan: dict[str, int] = {}
    completed_scans = 0
    failed_scans = 0
    scan_findings_total = 0

    for s in scans:
        if s.status == "completed":
            completed_scans += 1
            completed_types_by_asset.setdefault(s.asset_id, set()).add(s.scan_type)
            fc = s.findings_count or 0
            scan_findings_total += fc
            findings_by_asset_scan[s.asset_id] = findings_by_asset_scan.get(s.asset_id, 0) + fc
        elif s.status in {"failed", "stopped"}:
            failed_scans += 1

    scanned_assets = {s.asset_id for s in scans if s.status == "completed"}
    coverage_gaps = [f"{a.name} ({a.target}) — never completed scan" for a in assets if a.id not in scanned_assets]

    # Severity & SLA metrics across all_findings
    closed_states = {
        FindingStatus.VERIFIED_CLOSED.value,
        FindingStatus.FALSE_POSITIVE.value,
        FindingStatus.RISK_ACCEPTED.value,
    }
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    open_findings = 0
    overdue_findings = 0
    risk_accepted = 0
    verified_closed = 0
    for f in all_findings:
        if f.status == FindingStatus.RISK_ACCEPTED.value:
            risk_accepted += 1
        elif f.status == FindingStatus.VERIFIED_CLOSED.value:
            verified_closed += 1
        if f.status not in closed_states:
            open_findings += 1
            sev_key = (f.severity or "info").lower()
            sev_counts[sev_key] = sev_counts.get(sev_key, 0) + 1
            if f.due_date and f.due_date.replace(tzinfo=timezone.utc) < now:
                overdue_findings += 1

    unscanned_count = len(coverage_gaps)
    if sev_counts["critical"] > 0 or overdue_findings > 0:
        posture_summary = (
            f"Elevated Risk — {sev_counts['critical']} open Critical finding(s) and {overdue_findings} overdue item(s) "
            f"require immediate remediation. {unscanned_count} asset(s) lack completed scans."
        )
    elif unscanned_count > 0:
        posture_summary = (
            f"Incomplete Coverage — {unscanned_count} of {len(assets)} asset(s) have not completed scanning; "
            f"unscanned assets cannot be reported as healthy. {scan_findings_total} scan-detected finding(s) logged in DefectDojo."
        )
    elif sev_counts["high"] > 0 or scan_findings_total > 0:
        posture_summary = (
            f"Moderate Risk — {len(assets)} asset(s) scanned with {open_findings} open tracked finding(s) "
            f"and {scan_findings_total} scan-detected finding(s) in DefectDojo."
        )
    else:
        posture_summary = f"Healthy / Low Risk — all {len(assets)} scoped asset(s) scanned with no open critical or high risks."

    decisions_needed: list[str] = []
    if overdue_findings > 0:
        decisions_needed.append(f"Escalate {overdue_findings} overdue remediation item(s) past SLA due date.")
    if unscanned_count > 0:
        decisions_needed.append(f"Approve scope/credentials for {unscanned_count} unscanned asset(s) to close coverage gaps.")
    if failed_scans > 0:
        decisions_needed.append(f"Review {failed_scans} failed or stopped scan run(s) and re-run once resolved.")
    if not decisions_needed:
        decisions_needed.append("Continue scheduled scanning and SLA tracking; no immediate blockers.")

    asset_summaries = [
        {
            "name": a.name,
            "target": a.target,
            "criticality": a.criticality,
            "coverage_label": "Scanned" if a.id in scanned_assets else "Never Scanned",
            "completed_tests": sorted(completed_types_by_asset.get(a.id, set())),
            "findings_detected": findings_by_asset_scan.get(a.id, 0),
        }
        for a in assets
    ]
    scan_summaries = [
        {
            "asset_name": asset_by_id[s.asset_id].name if s.asset_id in asset_by_id else s.asset_id[:8],
            "scan_type": s.scan_type,
            "status": s.status,
            "findings_count": s.findings_count if s.findings_count is not None else "-",
            "defectdojo_test_id": s.defectdojo_test_id if s.defectdojo_test_id is not None else "-",
            "date": (s.finished_at or s.started_at or s.created_at).strftime("%Y-%m-%d %H:%M"),
        }
        for s in scans
    ]

    if scans:
        dates = [s.created_at for s in scans]
        scan_dates = f"{min(dates).strftime('%Y-%m-%d')} to {max(dates).strftime('%Y-%m-%d')}"
    else:
        scan_dates = now.strftime("%Y-%m-%d")

    pdf_bytes, sha256_hex = generate_a4_pdf(
        report_type=body.report_type,
        classification=body.classification,
        scope_summary=f"{len(assets)} asset(s) in scope",
        scan_dates=scan_dates,
        tools_versions=[
            "Nmap 7.993",
            "Nuclei v3.11.1",
            "ZAP 2.17.1",
            "testssl.sh 3.2.2",
            "Lynis 3.1.7",
            "Trivy 0.77.0",
            "Semgrep 1.189.0",
            "Betterleaks v1.10.1",
            "OSV-Scanner v2.7.1",
            "Prowler 5.x",
            "Greenbone OpenVAS 26.x",
        ],
        coverage_gaps=coverage_gaps,
        findings=[
            {
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "priority_score": f.priority_score,
                "due_date": f.due_date.isoformat() if f.due_date else "",
            }
            for f in findings
        ],
        posture_summary=posture_summary,
        metrics={
            "total_assets": len(assets),
            "scanned_assets": len(scanned_assets),
            "unscanned_or_partial_assets": unscanned_count,
            "completed_scans": completed_scans,
            "failed_scans": failed_scans,
            "open_findings": open_findings,
            "severity_counts": sev_counts,
            "overdue_findings": overdue_findings,
            "risk_accepted": risk_accepted,
            "verified_closed": verified_closed,
            "scan_findings_total": scan_findings_total,
        },
        asset_summaries=asset_summaries,
        scan_summaries=scan_summaries,
        decisions_needed=decisions_needed,
    )

    rec = GeneratedReport(
        report_type=body.report_type,
        classification=body.classification,
        requested_by=actor.id,
        owner_filter_id=owner_filter,
        sha256_hash=sha256_hex,
        pdf_bytes=pdf_bytes,
    )
    db.add(rec)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="report.generated",
        resource_type="report",
        resource_id=rec.id,
        details={"report_type": body.report_type, "sha256_hash": sha256_hex},
    )
    await db.commit()
    return {"id": rec.id, "report_type": rec.report_type, "sha256_hash": rec.sha256_hash, "size_bytes": len(pdf_bytes)}


@router.get("/{report_id}/download")
async def download_report(
    report_id: str,
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    rec = (await db.execute(select(GeneratedReport).where(GeneratedReport.id == report_id))).scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    if actor.role == UserRole.SYSTEM_OWNER.value and rec.owner_filter_id != actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot download another owner's report")

    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="report.downloaded",
        resource_type="report",
        resource_id=rec.id,
        details={"sha256_hash": rec.sha256_hash},
    )
    await db.commit()
    return Response(
        content=rec.pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="audit-{rec.report_type}-{rec.id[:8]}.pdf"'},
    )
