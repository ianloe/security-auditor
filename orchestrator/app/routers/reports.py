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

    findings = list(
        (await db.execute(finding_stmt.order_by(FindingTracking.priority_score.desc()))).scalars().all()
    )

    if body.report_type == "fix_progress":
        findings = [
            f
            for f in findings
            if f.status
            in {
                FindingStatus.VERIFIED_CLOSED.value,
                FindingStatus.RISK_ACCEPTED.value,
            }
            or f.is_regression
            or (f.due_date and f.due_date.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc))
        ]

    # Coverage gaps
    scans = list((await db.execute(select(ScanRun))).scalars().all())
    scanned_assets = {s.asset_id for s in scans if s.status == "completed"}
    coverage_gaps = [f"{a.name} ({a.target}) — never completed scan" for a in assets if a.id not in scanned_assets]

    pdf_bytes, sha256_hex = generate_a4_pdf(
        report_type=body.report_type,
        classification=body.classification,
        scope_summary=f"{len(assets)} asset(s) in scope",
        scan_dates=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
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
