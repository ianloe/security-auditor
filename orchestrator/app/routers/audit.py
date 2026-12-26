from datetime import timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import GENESIS_HASH, compute_entry_hash
from app.database import get_db
from app.deps import require_roles
from app.models import AuditLog, User, UserRole
from app.schemas import AuditLogOut

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("", response_model=list[AuditLogOut])
async def list_audit_logs(
    limit: int = 100,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 500)))
    return list(res.scalars().all())


@router.get("/verify")
async def verify_audit_chain(
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AuditLog).order_by(AuditLog.id.asc()))
    entries = list(res.scalars().all())
    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {"valid": False, "broken_at_id": entry.id}
        ts = entry.timestamp if entry.timestamp.tzinfo else entry.timestamp.replace(tzinfo=timezone.utc)
        expected_hash = compute_entry_hash(
            prev_hash=entry.prev_hash,
            timestamp_iso=ts.isoformat(),
            actor_id=entry.actor_id,
            actor_role=entry.actor_role,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            details=entry.details,
        )
        if entry.entry_hash != expected_hash:
            return {"valid": False, "broken_at_id": entry.id}
        expected_prev = entry.entry_hash
    return {"valid": True, "entries_verified": len(entries)}
