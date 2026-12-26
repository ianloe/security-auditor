from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import func, select

from app.config import settings
from app.database import AsyncSessionLocal, Base, engine
from app.models import User, UserRole
from app.routers import ai, ai_testing, assets_scopes, audit, auth, credentials, dashboard, findings, reports, scans
from app.security import hash_password


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    if settings.orch_admin_password:
        async with AsyncSessionLocal() as session:
            count = (await session.execute(select(func.count(User.id)))).scalar() or 0
            if count == 0:
                session.add(
                    User(
                        username=settings.orch_admin_user,
                        email=f"{settings.orch_admin_user}@internal.local",
                        password_hash=hash_password(settings.orch_admin_password),
                        role=UserRole.ADMINISTRATOR.value,
                    )
                )
                await session.commit()
    yield


app = FastAPI(
    title="Internal Security Auditor Orchestrator",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(auth.router)
app.include_router(assets_scopes.router)
app.include_router(scans.router)
app.include_router(credentials.router)
app.include_router(findings.router)
app.include_router(dashboard.router)
app.include_router(reports.router)
app.include_router(ai.router)
app.include_router(ai_testing.router)
app.include_router(audit.router)


@app.get("/health")
async def health():
    return {"status": "ok"}
