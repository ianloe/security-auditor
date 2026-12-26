from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.database import Base, engine
from app.routers import ai, ai_testing, assets_scopes, audit, auth, credentials, dashboard, findings, reports, scans


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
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
