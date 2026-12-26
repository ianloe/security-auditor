from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import record_audit
from app.database import get_db
from app.deps import get_current_user, require_roles
from app.models import (
    Asset,
    FindingStatus,
    FindingTracking,
    ScanRun,
    ScanStatus,
    Scope,
    SLAConfig,
    SystemSetting,
    User,
    UserRole,
)
from app.prioritisation import DEFAULT_SLA_DAYS, compute_priority_score
from app.queue import enqueue_scan_job
from app.redactor import redact_secrets
from app.schemas import FindingCreate, FindingOut, FindingStatusUpdate, ScanOut, SLAConfigUpdate
from app.scope_enforcer import ScopeViolationError, validate_scan_against_scope

router = APIRouter(prefix="/api/v1", tags=["findings-and-sla"])


async def _get_sla_days(db: AsyncSession, severity: str) -> int:
    sev = severity.lower()
    res = await db.execute(select(SLAConfig).where(SLAConfig.severity == sev))
    cfg = res.scalar_one_or_none()
    return cfg.days if cfg else DEFAULT_SLA_DAYS.get(sev, 90)


@router.get("/sla")
async def get_sla(
    _actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(SLAConfig))
    overrides = {row.severity: row.days for row in res.scalars().all()}
    return {**DEFAULT_SLA_DAYS, **overrides}


@router.put("/sla")
async def update_sla(
    body: SLAConfigUpdate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    for sev, days in body.model_dump().items():
        res = await db.execute(select(SLAConfig).where(SLAConfig.severity == sev))
        cfg = res.scalar_one_or_none()
        if cfg is None:
            db.add(SLAConfig(severity=sev, days=days))
        else:
            cfg.days = days
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="sla.updated",
        resource_type="sla_config",
        details=body.model_dump(),
    )
    await db.commit()
    return body.model_dump()


@router.post("/findings", response_model=FindingOut, status_code=status.HTTP_201_CREATED)
async def create_finding(
    body: FindingCreate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    asset_res = await db.execute(select(Asset).where(Asset.id == body.asset_id))
    asset = asset_res.scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    sla_days = await _get_sla_days(db, body.severity)
    now = datetime.now(timezone.utc)
    score, explanation = compute_priority_score(
        severity=body.severity,
        kev_listed=body.kev_listed,
        epss_score=body.epss_score,
        asset_criticality=asset.criticality,
    )

    finding = FindingTracking(
        asset_id=asset.id,
        scan_type=body.scan_type,
        check_key=body.check_key,
        title=body.title,
        severity=body.severity.lower(),
        status=FindingStatus.NEW.value,
        owner_id=body.owner_id or asset.owner_id,
        due_date=now + timedelta(days=sla_days),
        evidence=redact_secrets(body.evidence) if body.evidence else None,
        defectdojo_finding_id=body.defectdojo_finding_id,
        kev_listed=body.kev_listed,
        epss_score=body.epss_score,
        priority_score=score,
        priority_explanation=explanation,
    )
    db.add(finding)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="finding.created",
        resource_type="finding",
        resource_id=finding.id,
        details={"check_key": finding.check_key, "priority_score": score},
    )
    await db.commit()
    await db.refresh(finding)
    return finding


@router.get("/findings", response_model=list[FindingOut])
async def list_findings(
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(FindingTracking).join(Asset, FindingTracking.asset_id == Asset.id)
    if actor.role == UserRole.SYSTEM_OWNER.value:
        stmt = stmt.where(Asset.owner_id == actor.id)
    res = await db.execute(stmt.order_by(FindingTracking.priority_score.desc(), FindingTracking.created_at.desc()))
    return list(res.scalars().all())


@router.patch("/findings/{finding_id}/status", response_model=FindingOut)
async def update_finding_status(
    finding_id: str,
    body: FindingStatusUpdate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR, UserRole.SYSTEM_OWNER)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(FindingTracking).where(FindingTracking.id == finding_id))
    finding = res.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    asset_res = await db.execute(select(Asset).where(Asset.id == finding.asset_id))
    asset = asset_res.scalar_one()
    if actor.role == UserRole.SYSTEM_OWNER.value and asset.owner_id != actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot modify another owner's finding")

    if body.status == FindingStatus.VERIFIED_CLOSED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Findings can only transition to verified_closed via a successful verification re-scan.",
        )

    if body.status == FindingStatus.RISK_ACCEPTED:
        if actor.role not in (UserRole.ADMINISTRATOR.value, UserRole.AUDITOR.value):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only auditors/admins can accept risk")
        if not body.risk_reason or not body.risk_expires_at:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Risk acceptance requires risk_reason and risk_expires_at.",
            )
        finding.risk_approver_id = actor.id
        finding.risk_reason = body.risk_reason
        finding.risk_expires_at = body.risk_expires_at

    finding.status = body.status.value
    if body.owner_id is not None:
        finding.owner_id = body.owner_id
    if body.notes is not None:
        finding.notes = body.notes
    finding.updated_at = datetime.now(timezone.utc)

    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="finding.status_changed",
        resource_type="finding",
        resource_id=finding.id,
        details={"new_status": finding.status},
    )
    await db.commit()
    await db.refresh(finding)
    return finding


@router.post("/findings/{finding_id}/retest", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def retest_finding(
    finding_id: str,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR, UserRole.SYSTEM_OWNER)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(FindingTracking).where(FindingTracking.id == finding_id))
    finding = res.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    asset = (await db.execute(select(Asset).where(Asset.id == finding.asset_id))).scalar_one()
    if actor.role == UserRole.SYSTEM_OWNER.value and asset.owner_id != actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot re-test another owner's asset")

    scope = (
        await db.execute(
            select(Scope)
            .where(Scope.asset_id == asset.id, Scope.active.is_(True))
            .order_by(Scope.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    gs_row = (await db.execute(select(SystemSetting).where(SystemSetting.key == "global_stop"))).scalar_one_or_none()
    global_stop = gs_row is not None and gs_row.value == "true"

    try:
        resolved_ips = validate_scan_against_scope(
            asset=asset,
            scope=scope,
            scan_type=finding.scan_type,
            intrusive_approved=False,
            global_stop=global_stop,
        )
    except ScopeViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    assert scope is not None
    scan = ScanRun(
        asset_id=asset.id,
        scope_id=scope.id,
        scan_type=finding.scan_type,
        status=ScanStatus.QUEUED.value,
        intrusive_approved=False,
        requested_by=actor.id,
    )
    db.add(scan)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="finding.retest_queued",
        resource_type="finding",
        resource_id=finding.id,
        details={"scan_id": scan.id, "check_key": finding.check_key},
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
            "intrusive_approved": False,
            "retest_finding_id": finding.id,
        }
    )
    return scan
