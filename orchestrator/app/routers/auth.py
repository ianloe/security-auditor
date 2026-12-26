import pyotp
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import record_audit
from app.config import settings
from app.database import get_db
from app.deps import get_current_user, require_roles
from app.models import User, UserRole
from app.schemas import (
    LoginRequest,
    MFASetupOut,
    MFAVerifyRequest,
    TokenResponse,
    UserCreate,
    UserOut,
)
from app.security import (
    create_access_token,
    decrypt_secret,
    encrypt_secret,
    generate_totp_secret,
    hash_password,
    verify_password,
    verify_totp_code,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(User).where(User.username == body.username))
    user = res.scalar_one_or_none()
    if not user or not user.is_active or not user.password_hash:
        await record_audit(
            db,
            actor_id=user.id if user else None,
            actor_role=user.role if user else None,
            action="auth.login_failed",
            resource_type="user",
            details={"username": body.username, "reason": "invalid_credentials"},
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not verify_password(body.password, user.password_hash):
        await record_audit(
            db,
            actor_id=user.id,
            actor_role=user.role,
            action="auth.login_failed",
            resource_type="user",
            resource_id=user.id,
            details={"reason": "wrong_password"},
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.mfa_enabled:
        if not body.mfa_code or not user.mfa_secret_enc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA code required")
        secret = decrypt_secret(user.mfa_secret_enc)
        if not verify_totp_code(secret, body.mfa_code):
            await record_audit(
                db,
                actor_id=user.id,
                actor_role=user.role,
                action="auth.mfa_failed",
                resource_type="user",
                resource_id=user.id,
            )
            await db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code")

    token = create_access_token(user.id, user.role)
    await record_audit(
        db,
        actor_id=user.id,
        actor_role=user.role,
        action="auth.login_success",
        resource_type="user",
        resource_id=user.id,
    )
    await db.commit()
    return TokenResponse(access_token=token, role=user.role)


@router.post("/mfa/setup", response_model=MFASetupOut)
async def setup_mfa(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    secret = generate_totp_secret()
    user.mfa_secret_enc = encrypt_secret(secret)
    user.mfa_enabled = False
    await record_audit(
        db,
        actor_id=user.id,
        actor_role=user.role,
        action="auth.mfa_setup_initiated",
        resource_type="user",
        resource_id=user.id,
    )
    await db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="InternalSecurityAuditor")
    return MFASetupOut(secret=secret, provisioning_uri=uri)


@router.post("/mfa/verify", response_model=UserOut)
async def verify_and_enable_mfa(
    body: MFAVerifyRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not user.mfa_secret_enc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA setup not initiated")
    secret = decrypt_secret(user.mfa_secret_enc)
    if not verify_totp_code(secret, body.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")
    user.mfa_enabled = True
    await record_audit(
        db,
        actor_id=user.id,
        actor_role=user.role,
        action="auth.mfa_enabled",
        resource_type="user",
        resource_id=user.id,
    )
    await db.commit()
    await db.refresh(user)
    return user


@router.get("/oidc/config")
async def get_oidc_config():
    return {
        "enabled": settings.oidc_enabled,
        "issuer": settings.oidc_issuer if settings.oidc_enabled else None,
        "client_id": settings.oidc_client_id if settings.oidc_enabled else None,
    }


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    existing = await db.execute(select(User).where((User.username == body.username) | (User.email == body.email)))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username or email already exists")

    user = User(
        username=body.username,
        email=body.email,
        password_hash=hash_password(body.password),
        role=body.role.value,
    )
    db.add(user)
    await db.flush()
    await record_audit(
        db,
        actor_id=admin.id,
        actor_role=admin.role,
        action="user.created",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "role": user.role},
    )
    await db.commit()
    await db.refresh(user)
    return user


@router.get("/me", response_model=UserOut)
async def get_me(user: User = Depends(get_current_user)):
    return user
