from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import record_audit
from app.config import settings
from app.database import get_db
from app.defectdojo import DefectDojoClient, DefectDojoError
from app.deps import get_current_user, require_roles
from app.models import (
    Asset,
    FindingStatus,
    FindingTracking,
    ScanRun,
    ScanStatus,
    Scope,
    SystemSetting,
    User,
    UserRole,
)
from app.prioritisation import DEFAULT_SLA_DAYS, compute_priority_score
from app.queue import enqueue_scan_job, remove_scan_job
from app.redactor import convert_betterleaks_to_generic_findings, redact_secrets
from app.schemas import ScanCreate, ScanDetailOut, ScanIngestRequest, ScanOut
from app.scope_enforcer import ScopeViolationError, validate_scan_against_scope

router = APIRouter(prefix="/api/v1", tags=["scans"])


def get_defectdojo_client() -> DefectDojoClient:
    return DefectDojoClient()


async def is_global_stop(db: AsyncSession) -> bool:
    res = await db.execute(select(SystemSetting).where(SystemSetting.key == "global_stop"))
    setting = res.scalar_one_or_none()
    return setting is not None and setting.value == "true"


@router.post("/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(
    body: ScanCreate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR, UserRole.SYSTEM_OWNER)),
    db: AsyncSession = Depends(get_db),
):
    asset_res = await db.execute(select(Asset).where(Asset.id == body.asset_id))
    asset = asset_res.scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    if actor.role == UserRole.SYSTEM_OWNER.value and asset.owner_id != actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot scan another owner's asset")

    # Rate limiting check (per user per minute)
    one_min_ago = datetime.now(timezone.utc) - timedelta(minutes=1)
    count_res = await db.execute(
        select(func.count(ScanRun.id)).where(
            ScanRun.requested_by == actor.id,
            ScanRun.created_at >= one_min_ago,
        )
    )
    if (count_res.scalar() or 0) >= settings.rate_limit_scans_per_min:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Scan rate limit exceeded")

    # Fetch most recent active scope for asset
    scope_res = await db.execute(
        select(Scope)
        .where(Scope.asset_id == asset.id, Scope.active.is_(True))
        .order_by(Scope.created_at.desc())
        .limit(1)
    )
    scope = scope_res.scalar_one_or_none()

    global_stop = await is_global_stop(db)

    try:
        resolved_ips = validate_scan_against_scope(
            asset=asset,
            scope=scope,
            scan_type=body.scan_type,
            intrusive_approved=body.intrusive_approved,
            global_stop=global_stop,
        )
    except ScopeViolationError as exc:
        await record_audit(
            db,
            actor_id=actor.id,
            actor_role=actor.role,
            action="scan.refused",
            resource_type="asset",
            resource_id=asset.id,
            details={"scan_type": body.scan_type, "reason": str(exc)},
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    assert scope is not None
    scan = ScanRun(
        asset_id=asset.id,
        scope_id=scope.id,
        scan_type=body.scan_type,
        status=ScanStatus.QUEUED.value,
        intrusive_approved=body.intrusive_approved,
        requested_by=actor.id,
        approved_by=actor.id if body.intrusive_approved else None,
    )
    db.add(scan)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="scan.queued",
        resource_type="scan_run",
        resource_id=scan.id,
        details={"asset_id": asset.id, "scan_type": body.scan_type, "resolved_ips": resolved_ips},
    )
    await db.commit()
    await db.refresh(scan)
    await enqueue_scan_job(
        {
            "scan_id": scan.id,
            "asset_id": asset.id,
            "asset_name": asset.name,
            "target": asset.target,
            "approved_cidr_or_ips": resolved_ips,
            "scan_type": scan.scan_type,
            "intrusive_approved": scan.intrusive_approved,
        }
    )
    return scan


async def _require_worker_or_auditor(
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> User | None:
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1]
        if settings.worker_api_token and token == settings.worker_api_token:
            return None  # Authenticated internal worker
    from app.deps import bearer_scheme, get_current_user
    from fastapi.security import HTTPAuthorizationCredentials

    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=authorization.split(" ", 1)[1]) if authorization and authorization.startswith("Bearer ") else None
    user = await get_current_user(creds=creds, db=db)
    if user.role not in (UserRole.ADMINISTRATOR.value, UserRole.AUDITOR.value):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
    return user


@router.post("/scans/{scan_id}/ingest", response_model=ScanOut)
async def ingest_scan_result(
    scan_id: str,
    body: ScanIngestRequest,
    actor: User | None = Depends(_require_worker_or_auditor),
    db: AsyncSession = Depends(get_db),
    dd_client: DefectDojoClient = Depends(get_defectdojo_client),
):
    res = await db.execute(select(ScanRun).where(ScanRun.id == scan_id))
    scan = res.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan run not found")

    asset_res = await db.execute(select(Asset).where(Asset.id == scan.asset_id))
    asset = asset_res.scalar_one()

    actor_id = actor.id if actor else None
    actor_role = actor.role if actor else "worker"

    now = datetime.now(timezone.utc)
    if body.status == ScanStatus.RUNNING.value:
        scan.status = ScanStatus.RUNNING.value
        if scan.started_at is None:
            scan.started_at = now
        if body.report_content:
            scan.report_output = redact_secrets(body.report_content)[:200000]
        await db.commit()
        await db.refresh(scan)
        return scan

    scan.finished_at = now

    if body.status in (ScanStatus.FAILED.value, ScanStatus.PARTIAL.value, ScanStatus.STOPPED.value):
        # Failed, partial, or stopped scans MUST NEVER close any finding
        scan.status = body.status
        scan.error_message = body.error_message or f"Scan ended with status '{body.status}'"
        await record_audit(
            db,
            actor_id=actor_id,
            actor_role=actor_role,
            action="scan.failed",
            resource_type="scan_run",
            resource_id=scan.id,
            details={"status": scan.status, "error": scan.error_message},
        )
        await db.commit()
        await db.refresh(scan)
        return scan

    if body.status != ScanStatus.COMPLETED.value or body.report_content is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Completed scan ingest requires report_content",
        )

    report_text = body.report_content
    if scan.scan_type == "betterleaks":
        report_text = convert_betterleaks_to_generic_findings(report_text)
    else:
        report_text = redact_secrets(report_text)

    if report_text.strip() and report_text.strip() != "{}":
        scan.report_output = report_text[:200000]  # Store redacted scan output for UI viewing
        try:
            dd_resp = await dd_client.reimport_scan(
                scan_type=scan.scan_type,
                product_name=asset.name,
                engagement_name=f"Automated-{scan.scan_type}",
                report_bytes=report_text.encode("utf-8"),
                filename=body.filename,
            )
        except DefectDojoError as exc:
            scan.status = ScanStatus.FAILED.value
            scan.error_message = str(exc)
            await record_audit(
                db,
                actor_id=actor_id,
                actor_role=actor_role,
                action="scan.ingest_failed",
                resource_type="scan_run",
                resource_id=scan.id,
                details={"error": str(exc)},
            )
            await db.commit()
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    else:
        dd_resp = {"test": None, "finding_count": 0}

    scan.status = ScanStatus.COMPLETED.value
    scan.defectdojo_test_id = dd_resp.get("test") or dd_resp.get("test_id")
    scan.findings_count = dd_resp.get("finding_count") or dd_resp.get("findings_count") or 0

    if scan.defectdojo_test_id:
        dd_findings = await dd_client.list_findings_for_test(scan.defectdojo_test_id)
        if dd_findings:
            scan.findings_count = len(dd_findings)
            await sync_defectdojo_findings_to_db(db, dd_findings, asset=asset, scan_type=scan.scan_type, now=now)

    # Verification & regression reconciliation when detected_check_keys are provided
    if body.detected_check_keys is not None:
        detected = set(body.detected_check_keys)
        tracked_res = await db.execute(
            select(FindingTracking).where(
                FindingTracking.asset_id == scan.asset_id,
                FindingTracking.scan_type == scan.scan_type,
            )
        )
        for finding in tracked_res.scalars().all():
            if (
                finding.status == FindingStatus.FIXED_AWAITING_VERIFICATION.value
                and finding.check_key not in detected
            ):
                finding.status = FindingStatus.VERIFIED_CLOSED.value
                finding.closed_at = now
                finding.updated_at = now
                await record_audit(
                    db,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    action="finding.verified_closed",
                    resource_type="finding",
                    resource_id=finding.id,
                    details={"scan_id": scan.id},
                )
            elif (
                finding.status == FindingStatus.VERIFIED_CLOSED.value
                and finding.check_key in detected
            ):
                finding.status = FindingStatus.NEW.value
                finding.is_regression = True
                finding.regression_count += 1
                finding.closed_at = None
                finding.updated_at = now
                await record_audit(
                    db,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    action="finding.regression_reopened",
                    resource_type="finding",
                    resource_id=finding.id,
                    details={"scan_id": scan.id, "regression_count": finding.regression_count},
                )

    await record_audit(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        action="scan.completed",
        resource_type="scan_run",
        resource_id=scan.id,
        details={
            "defectdojo_test_id": scan.defectdojo_test_id,
            "findings_count": scan.findings_count,
        },
    )
    await db.commit()
    await db.refresh(scan)
    return scan


@router.get("/scans", response_model=list[ScanOut])
async def list_scans(
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(ScanRun).join(Asset, ScanRun.asset_id == Asset.id)
    if actor.role == UserRole.SYSTEM_OWNER.value:
        stmt = stmt.where(Asset.owner_id == actor.id)
    res = await db.execute(stmt.order_by(ScanRun.created_at.desc()))
    return list(res.scalars().all())


async def sync_defectdojo_findings_to_db(
    db: AsyncSession,
    dd_findings: list[dict],
    *,
    asset: Asset,
    scan_type: str,
    now: datetime,
) -> int:
    """Upsert DefectDojo findings into FindingTracking so dashboard and PDF reports stay in sync."""
    synced = 0
    for f in dd_findings:
        if f.get("is_mitigated") or not f.get("active", True):
            continue
        dd_id = f.get("id")
        check_key = str(f.get("hash_code") or f"dd-{dd_id}")[:255]
        sev = str(f.get("severity") or "info").lower()
        if sev == "informational":
            sev = "info"
        if sev not in DEFAULT_SLA_DAYS:
            sev = "info"

        title = redact_secrets(str(f.get("title") or "Untitled Finding"))[:512]
        desc = str(f.get("description") or "").strip()
        mit = str(f.get("mitigation") or "").strip()
        evidence_raw = f"{desc}\n\nRemediation:\n{mit}".strip() if mit else desc
        evidence = redact_secrets(evidence_raw)[:4000] if evidence_raw else None

        existing = (
            await db.execute(
                select(FindingTracking).where(
                    FindingTracking.asset_id == asset.id,
                    FindingTracking.scan_type == scan_type,
                    FindingTracking.check_key == check_key,
                )
            )
        ).scalar_one_or_none()

        if existing is None:
            score, explanation = compute_priority_score(
                severity=sev,
                kev_listed=False,
                epss_score=0.0,
                asset_criticality=asset.criticality,
            )
            sla_days = DEFAULT_SLA_DAYS.get(sev, 90)
            db.add(
                FindingTracking(
                    asset_id=asset.id,
                    scan_type=scan_type,
                    check_key=check_key,
                    title=title,
                    severity=sev,
                    status=FindingStatus.NEW.value,
                    priority_score=score,
                    priority_explanation=explanation,
                    evidence=evidence,
                    defectdojo_finding_id=dd_id,
                    due_date=now + timedelta(days=sla_days),
                )
            )
            synced += 1
        else:
            existing.title = title
            existing.severity = sev
            if evidence:
                existing.evidence = evidence
            if dd_id:
                existing.defectdojo_finding_id = dd_id
            existing.updated_at = now
    return synced


@router.get("/scans/{scan_id}", response_model=ScanDetailOut)
async def get_scan_detail(
    scan_id: str,
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    scan = (await db.execute(select(ScanRun).where(ScanRun.id == scan_id))).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan run not found")
    asset = (await db.execute(select(Asset).where(Asset.id == scan.asset_id))).scalar_one()
    if actor.role == UserRole.SYSTEM_OWNER.value and asset.owner_id != actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot view another owner's scan")
    return scan


@router.delete("/scans/{scan_id}", status_code=status.HTTP_200_OK)
async def delete_scan_job(
    scan_id: str,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR, UserRole.SYSTEM_OWNER)),
    db: AsyncSession = Depends(get_db),
):
    scan = (await db.execute(select(ScanRun).where(ScanRun.id == scan_id))).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan run not found")
    asset = (await db.execute(select(Asset).where(Asset.id == scan.asset_id))).scalar_one()
    if actor.role == UserRole.SYSTEM_OWNER.value and asset.owner_id != actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot remove another owner's scan")

    removed_from_queue = await remove_scan_job(scan.id, scan.scan_type)
    if scan.status == ScanStatus.RUNNING.value:
        scan.status = ScanStatus.STOPPED.value
        scan.finished_at = datetime.now(timezone.utc)
        action = "scan.stopped"
    else:
        await db.delete(scan)
        action = "scan.deleted"

    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action=action,
        resource_type="scan_run",
        resource_id=scan_id,
        details={"removed_from_queue": removed_from_queue},
    )
    await db.commit()
    return {"deleted": action == "scan.deleted", "stopped": action == "scan.stopped", "removed_from_queue": removed_from_queue}


@router.post("/system/stop")
async def trigger_global_stop(
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(SystemSetting).where(SystemSetting.key == "global_stop"))
    setting = res.scalar_one_or_none()
    if setting is None:
        setting = SystemSetting(key="global_stop", value="true")
        db.add(setting)
    else:
        setting.value = "true"

    # Mark all queued/running scans as stopped
    active_res = await db.execute(
        select(ScanRun).where(ScanRun.status.in_([ScanStatus.QUEUED.value, ScanStatus.RUNNING.value]))
    )
    stopped_count = 0
    now = datetime.now(timezone.utc)
    for run in active_res.scalars().all():
        run.status = ScanStatus.STOPPED.value
        run.finished_at = now
        stopped_count += 1

    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="system.global_stop",
        resource_type="system",
        details={"stopped_scans": stopped_count},
    )
    await db.commit()
    return {"global_stop": True, "stopped_scans": stopped_count}


@router.post("/system/resume")
async def resume_system(
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(SystemSetting).where(SystemSetting.key == "global_stop"))
    setting = res.scalar_one_or_none()
    if setting is not None:
        setting.value = "false"
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="system.resumed",
        resource_type="system",
    )
    await db.commit()
    return {"global_stop": False}
