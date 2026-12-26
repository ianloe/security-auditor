from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import record_audit
from app.database import get_db
from app.deps import require_roles
from app.models import Credential, User, UserRole
from app.schemas import CredentialCreate, CredentialOut
from app.security import encrypt_secret

router = APIRouter(prefix="/api/v1/credentials", tags=["credentials"])


@router.post("", response_model=CredentialOut, status_code=status.HTTP_201_CREATED)
async def create_credential(
    body: CredentialCreate,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    existing = await db.execute(select(Credential).where(Credential.name == body.name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Credential name already exists")

    cred = Credential(
        name=body.name,
        cred_type=body.cred_type,
        encrypted_payload=encrypt_secret(body.secret_payload),
        created_by=actor.id,
    )
    db.add(cred)
    await db.flush()
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="credential.created",
        resource_type="credential",
        resource_id=cred.id,
        details={"name": cred.name, "cred_type": cred.cred_type},  # Never log secret_payload
    )
    await db.commit()
    await db.refresh(cred)
    return cred


@router.get("", response_model=list[CredentialOut])
async def list_credentials(
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Credential).order_by(Credential.created_at.desc()))
    return list(res.scalars().all())


@router.delete("/{cred_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_credential(
    cred_id: str,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Credential).where(Credential.id == cred_id))
    cred = res.scalar_one_or_none()
    if cred is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")
    await db.delete(cred)
    await record_audit(
        db,
        actor_id=actor.id,
        actor_role=actor.role,
        action="credential.deleted",
        resource_type="credential",
        resource_id=cred_id,
    )
    await db.commit()
