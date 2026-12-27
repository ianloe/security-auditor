from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.deps import get_current_user
from app.models import Asset, FindingStatus, FindingTracking, ScanRun, Scope, User, UserRole

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])

CLOSED_STATES = {
    FindingStatus.VERIFIED_CLOSED.value,
    FindingStatus.FALSE_POSITIVE.value,
    FindingStatus.RISK_ACCEPTED.value,
}


@router.get("/overview")
async def get_overview(
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    asset_stmt = select(Asset)
    if actor.role == UserRole.SYSTEM_OWNER.value:
        asset_stmt = asset_stmt.where(Asset.owner_id == actor.id)
    assets = list((await db.execute(asset_stmt)).scalars().all())
    asset_ids = {a.id for a in assets}

    findings = [
        f
        for f in (await db.execute(select(FindingTracking).order_by(FindingTracking.priority_score.desc()))).scalars().all()
        if f.asset_id in asset_ids
    ]
    scans = [s for s in (await db.execute(select(ScanRun))).scalars().all() if s.asset_id in asset_ids]
    scanned_ids = {s.asset_id for s in scans if s.status == "completed"}
    unscanned_count = len([a for a in assets if a.id not in scanned_ids])

    open_findings = [f for f in findings if f.status not in CLOSED_STATES]
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    now = datetime.now(timezone.utc)
    overdue_count = 0
    for f in open_findings:
        sev = f.severity.lower()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        if f.due_date:
            due = f.due_date if f.due_date.tzinfo else f.due_date.replace(tzinfo=timezone.utc)
            if due < now:
                overdue_count += 1

    closed_with_times = [f for f in findings if f.status == FindingStatus.VERIFIED_CLOSED.value and f.closed_at]
    mttr_days = 0.0
    if closed_with_times:
        total_days = sum(
            (
                (f.closed_at.replace(tzinfo=timezone.utc) if f.closed_at.tzinfo is None else f.closed_at)
                - (f.created_at.replace(tzinfo=timezone.utc) if f.created_at.tzinfo is None else f.created_at)
            ).total_seconds()
            / 86400.0
            for f in closed_with_times
            if f.closed_at
        )
        mttr_days = round(total_days / len(closed_with_times), 2)

    if unscanned_count > 0 and len(open_findings) == 0:
        risk_status = f"Incomplete Coverage: {unscanned_count} asset(s) have never been scanned."
    elif by_sev["critical"] > 0 or overdue_count > 0:
        risk_status = f"High Risk: {by_sev['critical']} Critical and {overdue_count} overdue finding(s) require immediate action."
    elif len(open_findings) > 0:
        risk_status = f"Moderate Risk: {len(open_findings)} open finding(s) under active remediation."
    else:
        risk_status = "Low Risk: All scoped assets scanned with zero open findings."

    return {
        "risk_status_plain_english": risk_status,
        "open_by_severity": by_sev,
        "overdue_count": overdue_count,
        "unscanned_assets": unscanned_count,
        "mttr_days": mttr_days,
        "top_10_actions": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "priority_score": f.priority_score,
                "priority_explanation": f.priority_explanation,
            }
            for f in open_findings[:10]
        ],
    }


ALL_SCAN_TYPES = [
    "nmap",
    "nuclei",
    "testssl",
    "zap",
    "zap_active",
    "lynis",
    "trivy",
    "semgrep",
    "betterleaks",
    "osv",
    "prowler",
    "openvas",
]


def _test_compatibility(target: str, fragile_mode: str, scan_type: str) -> tuple[bool, str | None]:
    """Return (compatible, reason_if_not) for running scan_type against this target."""
    if fragile_mode == "excluded":
        return False, "Asset is excluded"
    if fragile_mode == "discovery_only" and scan_type != "nmap":
        return False, "Discovery-only asset"

    t = target.strip()
    tl = t.lower()
    is_url = tl.startswith(("http://", "https://"))
    is_cloud = tl in {"aws", "azure", "gcp", "kubernetes", "k8s"} or tl.startswith(("aws:", "azure:", "gcp:", "k8s:"))
    is_repo_or_path = t.startswith(("/", "file://", "git://", "ssh://git@")) or tl.endswith(".git")
    is_image = (":" in t and not is_url and not t.startswith("[")) or any(
        reg in tl for reg in ("ghcr.io/", "docker.io/", "quay.io/", "gcr.io/")
    )
    is_network_host = not is_cloud and not is_repo_or_path and not is_image

    if scan_type == "prowler":
        return (True, None) if is_cloud else (False, "Cloud/Kubernetes targets only")
    if scan_type in {"semgrep", "betterleaks", "osv"}:
        return (True, None) if is_repo_or_path else (False, "Source code/repo targets only")
    if scan_type == "trivy":
        return (True, None) if (is_repo_or_path or is_image) else (False, "Container image or repo targets only")
    if scan_type == "lynis":
        if is_network_host and not is_url and "/" not in t:
            return True, None
        return False, "Linux host IP/hostname only (SSH)"
    if is_network_host:
        return True, None
    return False, "Network host/URL targets only"


@router.get("/coverage")
async def get_coverage(
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    asset_stmt = select(Asset)
    if actor.role == UserRole.SYSTEM_OWNER.value:
        asset_stmt = asset_stmt.where(Asset.owner_id == actor.id)
    assets = list((await db.execute(asset_stmt)).scalars().all())
    scans = list((await db.execute(select(ScanRun).order_by(ScanRun.created_at.desc()))).scalars().all())
    now = datetime.now(timezone.utc)
    scopes = list((await db.execute(select(Scope).where(Scope.active.is_(True)))).scalars().all())

    active_scope_types_by_asset: dict[str, set[str]] = {}
    has_active_scope: set[str] = set()
    for sc in scopes:
        exp = sc.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp > now:
            has_active_scope.add(sc.asset_id)
            active_scope_types_by_asset.setdefault(sc.asset_id, set()).update(sc.allowed_scan_types or [])

    latest_by_asset: dict[str, ScanRun] = {}
    latest_by_asset_type: dict[tuple[str, str], ScanRun] = {}
    for s in scans:
        if s.asset_id not in latest_by_asset:
            latest_by_asset[s.asset_id] = s
        key = (s.asset_id, s.scan_type)
        if key not in latest_by_asset_type:
            latest_by_asset_type[key] = s

    rows = []
    for a in assets:
        last = latest_by_asset.get(a.id)
        scoped_types = active_scope_types_by_asset.get(a.id, set())
        asset_has_scope = a.id in has_active_scope

        test_entries = []
        applicable_count = 0
        completed_count = 0
        for st in ALL_SCAN_TYPES:
            compatible, reason = _test_compatibility(a.target, a.fragile_mode, st)
            in_scope = (st in scoped_types) if asset_has_scope else True
            can_run = compatible and in_scope
            if compatible and not in_scope:
                reason = "Not in approved scope"

            run = latest_by_asset_type.get((a.id, st))
            status = run.status if run else "not_run"
            if can_run:
                applicable_count += 1
                if status == "completed":
                    completed_count += 1

            test_entries.append(
                {
                    "scan_type": st,
                    "can_run": can_run,
                    "compatible": compatible,
                    "in_scope": in_scope,
                    "reason": reason,
                    "status": status,
                    "last_run_at": (run.finished_at or run.started_at or run.created_at).isoformat() if run else None,
                    "findings_count": run.findings_count if run else None,
                }
            )

        if last is None:
            state = "never_scanned"
        elif applicable_count > 0 and completed_count == applicable_count:
            state = "scanned"
        elif completed_count > 0:
            state = "partial"
        else:
            state = "failed_or_incomplete"

        rows.append(
            {
                "asset_id": a.id,
                "name": a.name,
                "target": a.target,
                "fragile_mode": a.fragile_mode,
                "coverage_state": state,
                "completed_tests": completed_count,
                "applicable_tests": applicable_count,
                "tests": test_entries,
                "last_scan_status": last.status if last else None,
                "last_scanned_at": last.finished_at.isoformat() if last and last.finished_at else None,
            }
        )
    return rows
