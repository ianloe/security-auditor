import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    prev_hash: str,
    timestamp_iso: str,
    actor_id: str | None,
    actor_role: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    details: dict,
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "timestamp": timestamp_iso,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def record_audit(
    db: AsyncSession,
    *,
    actor_id: str | None,
    actor_role: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: dict | None = None,
) -> AuditLog:
    res = await db.execute(select(AuditLog).order_by(desc(AuditLog.id)).limit(1))
    last = res.scalar_one_or_none()
    prev_hash = last.entry_hash if last else GENESIS_HASH

    now = datetime.now(timezone.utc)
    safe_details = details or {}
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        timestamp_iso=now.isoformat(),
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=safe_details,
    )
    entry = AuditLog(
        timestamp=now,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=safe_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    await db.flush()
    return entry
