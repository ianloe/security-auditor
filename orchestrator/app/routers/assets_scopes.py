from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import record_audit
from app.database import get_db
from app.deps import get_current_user, require_roles
from app.models import Asset, Scope, User, UserRole
from app.schemas import AssetCreate, AssetOut, ScopeCreate, ScopeOut

router = APIRouter(prefix="/api/v1", tags=["assets-and-scopes"])


@router.post("/assets", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetCreate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    asset = Asset(
        name=body.name,
        target=body.target,
        owner_id=body.owner_id,
        criticality=body.criticality,
        fragile_mode=body.fragile_mode.value,
    )
    db.add(asset)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="asset.created",
        resource_type="asset",
        resource_id=asset.id,
        details={"target": asset.target, "owner_id": asset.owner_id, "fragile_mode": asset.fragile_mode},
    )
    await db.commit()
    await db.refresh(asset)
    return asset


@router.get("/assets", response_model=list[AssetOut])
async def list_assets(
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Asset)
    if actor.role == UserRole.SYSTEM_OWNER.value:
        stmt = stmt.where(Asset.owner_id == actor.id)
    res = await db.execute(stmt.order_by(Asset.created_at.desc()))
    return list(res.scalars().all())


@router.post("/scopes", response_model=ScopeOut, status_code=status.HTTP_201_CREATED)
async def create_scope(
    body: ScopeCreate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    asset_res = await db.execute(select(Asset).where(Asset.id == body.asset_id))
    if asset_res.scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    scope = Scope(
        asset_id=body.asset_id,
        owner_id=body.owner_id,
        approver_id=actor.id,
        auth_reference=body.auth_reference,
        allowed_scan_types=body.allowed_scan_types,
        time_window_start=body.time_window_start,
        time_window_end=body.time_window_end,
        expires_at=body.expires_at,
        active=True,
    )
    db.add(scope)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="scope.created",
        resource_type="scope",
        resource_id=scope.id,
        details={
            "asset_id": scope.asset_id,
            "auth_reference": scope.auth_reference,
            "allowed_scan_types": scope.allowed_scan_types,
        },
    )
    await db.commit()
    await db.refresh(scope)
    return scope


@router.get("/scopes", response_model=list[ScopeOut])
async def list_scopes(
    actor: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Scope)
    if actor.role == UserRole.SYSTEM_OWNER.value:
        stmt = stmt.where(Scope.owner_id == actor.id)
    res = await db.execute(stmt.order_by(Scope.created_at.desc()))
    return list(res.scalars().all())


@router.post("/scopes/{scope_id}/revoke", response_model=ScopeOut)
async def revoke_scope(
    scope_id: str,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Scope).where(Scope.id == scope_id))
    scope = res.scalar_one_or_none()
    if scope is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scope not found")
    scope.active = False
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="scope.revoked",
        resource_type="scope",
        resource_id=scope.id,
    )
    await db.commit()
    await db.refresh(scope)
    return scope
