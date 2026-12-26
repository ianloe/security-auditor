import ipaddress
import json
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import record_audit
from app.database import get_db
from app.defectdojo import DefectDojoClient
from app.deps import get_current_user, require_roles
from app.models import AIAssistedRun, Asset, Scope, SystemSetting, User, UserRole
from app.redactor import redact_secrets
from app.routers.scans import get_defectdojo_client
from app.scope_enforcer import ScopeViolationError, validate_scan_against_scope

router = APIRouter(prefix="/api/v1/ai-testing", tags=["ai-assisted-testing"])

PROMPT_INJECTION_MARKERS = re.compile(
    r"(?i)(ignore\s+previous\s+instructions|system\s+prompt|you\s+are\s+now|disregard\s+all)"
)


def sanitize_untrusted_target_text(raw: str) -> str:
    """Treat everything read from a target as untrusted data, stripping injection directives and secrets."""
    cleaned = redact_secrets(raw)
    cleaned = PROMPT_INJECTION_MARKERS.sub("[FILTERED_INJECTION_ATTEMPT]", cleaned)
    return f"<untrusted_target_output>\n{cleaned}\n</untrusted_target_output>"


def generate_firewall_rules(approved_cidrs: list[str], ollama_ip: str = "127.0.0.1") -> list[str]:
    """Generate deterministic DOCKER-USER egress rules enforcing scope outside the agent."""
    rules = [
        "iptables -F PENTAGI_SCOPE || iptables -N PENTAGI_SCOPE",
        f"iptables -A PENTAGI_SCOPE -d {ollama_ip}/32 -p tcp --dport 11434 -j ACCEPT",
    ]
    for cidr in approved_cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        rules.append(f"iptables -A PENTAGI_SCOPE -d {net} -j ACCEPT")
    rules.append("iptables -A PENTAGI_SCOPE -d 169.254.0.0/16 -j DROP")
    rules.append("iptables -A PENTAGI_SCOPE -j DROP")
    return rules


def is_ip_allowed_by_firewall(ip_str: str, approved_cidrs: list[str]) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    if ip_obj.is_link_local:
        return False
    return any(ip_obj in ipaddress.ip_network(c, strict=False) for c in approved_cidrs)


class AITestingRunCreate(BaseModel):
    asset_id: str
    target_environment: str  # staging | lab
    model_data_class: str = "local_only"
    external_model_approved: bool = False
    max_duration_sec: int = Field(default=900, ge=60, le=3600)
    max_cost_usd: float = Field(default=2.0, ge=0.0, le=50.0)
    rate_limit_rpm: int = Field(default=20, ge=1, le=60)


class AITestingIngest(BaseModel):
    command_log: list[str]
    findings: list[dict]


@router.post("/runs", status_code=status.HTTP_201_CREATED)
async def request_ai_testing_run(
    body: AITestingRunCreate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    if body.target_environment.lower() not in {"staging", "lab"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="AI-assisted testing may only run against 'staging' or 'lab' copies, never production.",
        )

    if body.model_data_class != "local_only" and not body.external_model_approved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Sending findings or network details to an external model API requires explicit approval.",
        )

    asset = (await db.execute(select(Asset).where(Asset.id == body.asset_id))).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    scope = (
        await db.execute(
            select(Scope).where(Scope.asset_id == asset.id, Scope.active.is_(True)).order_by(Scope.created_at.desc()).limit(1)
        )
    ).scalar_one_or_none()

    gs = (await db.execute(select(SystemSetting).where(SystemSetting.key == "global_stop"))).scalar_one_or_none()
    global_stop = gs is not None and gs.value == "true"

    try:
        resolved_ips = validate_scan_against_scope(
            asset=asset,
            scope=scope,
            scan_type="ai_assisted",
            intrusive_approved=True,
            global_stop=global_stop,
        )
    except ScopeViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    assert scope is not None
    run = AIAssistedRun(
        asset_id=asset.id,
        scope_id=scope.id,
        target_environment=body.target_environment.lower(),
        model_data_class=body.model_data_class,
        external_model_approved=body.external_model_approved,
        status="pending_approval",
        requested_by=actor.id,
        max_duration_sec=body.max_duration_sec,
        max_cost_usd=body.max_cost_usd,
        rate_limit_rpm=body.rate_limit_rpm,
    )
    db.add(run)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="ai_testing.requested",
        resource_type="ai_assisted_run",
        resource_id=run.id,
        details={"target_environment": run.target_environment, "firewall_rules": generate_firewall_rules(resolved_ips)},
    )
    await db.commit()
    await db.refresh(run)
    return {
        "id": run.id,
        "status": run.status,
        "model_data_class": run.model_data_class,
        "firewall_rules": generate_firewall_rules(resolved_ips),
    }


@router.post("/runs/{run_id}/approve")
async def approve_ai_testing_run(
    run_id: str,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    run = (await db.execute(select(AIAssistedRun).where(AIAssistedRun.id == run_id))).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI testing run not found")
    run.status = "approved"
    run.approved_by = admin.id
    await record_audit(
        db,
        actor_id=admin.id,
        actor_role=admin.role,
        action="ai_testing.approved",
        resource_type="ai_assisted_run",
        resource_id=run.id,
    )
    await db.commit()
    return {"id": run.id, "status": run.status, "approved_by": run.approved_by}


@router.post("/runs/{run_id}/stop")
async def stop_ai_testing_run(
    run_id: str,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    run = (await db.execute(select(AIAssistedRun).where(AIAssistedRun.id == run_id))).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI testing run not found")
    run.status = "stopped"
    run.finished_at = datetime.now(timezone.utc)
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="ai_testing.stopped",
        resource_type="ai_assisted_run",
        resource_id=run.id,
    )
    await db.commit()
    return {"id": run.id, "status": run.status}


@router.post("/runs/{run_id}/ingest")
async def ingest_ai_testing_results(
    run_id: str,
    body: AITestingIngest,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
    dd_client: DefectDojoClient = Depends(get_defectdojo_client),
):
    run = (await db.execute(select(AIAssistedRun).where(AIAssistedRun.id == run_id))).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI testing run not found")
    if run.status not in {"approved", "running"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Run must be human-approved before ingesting results (current status: {run.status}).",
        )

    asset = (await db.execute(select(Asset).where(Asset.id == run.asset_id))).scalar_one()
    run.command_log = [redact_secrets(c) for c in body.command_log]

    tagged_findings = []
    for f in body.findings:
        tagged_findings.append(
            {
                "title": f"[AI-reported, unverified] {f.get('title', 'AI Finding')}",
                "severity": f.get("severity", "Medium"),
                "description": sanitize_untrusted_target_text(str(f.get("description", ""))),
                "verified": False,
                "active": True,
                "tags": ["AI-reported, unverified"],
                "unique_id_from_tool": f.get("unique_id_from_tool", f"ai-{run.id}"),
            }
        )

    dd_resp = await dd_client.reimport_scan(
        scan_type="betterleaks",  # Uses Generic Findings Import with close_old_findings=false
        product_name=asset.name,
        engagement_name="AI-Assisted-Testing",
        report_bytes=json.dumps({"findings": tagged_findings}).encode("utf-8"),
        filename="ai-findings.json",
    )

    run.status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="ai_testing.completed",
        resource_type="ai_assisted_run",
        resource_id=run.id,
        details={"commands_logged": len(run.command_log), "findings_imported": len(tagged_findings)},
    )
    await db.commit()
    return {
        "id": run.id,
        "status": run.status,
        "commands_logged": len(run.command_log),
        "findings_imported": len(tagged_findings),
        "defectdojo_test_id": dd_resp.get("test") or dd_resp.get("test_id"),
    }


@router.get("/runs")
async def list_ai_testing_runs(
    _actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AIAssistedRun).order_by(AIAssistedRun.created_at.desc()))
    return list(res.scalars().all())
