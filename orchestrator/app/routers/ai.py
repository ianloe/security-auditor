import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai_gateway import (
    DEFAULT_PROVIDER_BASE_URLS,
    SUPPORTED_PROVIDERS,
    AIGatewayError,
    LiteLLMGatewayClient,
    redact_for_external_ai,
)
from app.audit import record_audit
from app.database import get_db
from app.deps import get_current_user, require_roles
from app.models import AIProvider, AITaskRoute, AIUsageLog, User, UserRole
from app.security import decrypt_secret, encrypt_secret

router = APIRouter(prefix="/api/v1/ai", tags=["ai-gateway"])


def get_litellm_client() -> LiteLLMGatewayClient:
    return LiteLLMGatewayClient()


class AIProviderCreate(BaseModel):
    name: str
    provider_type: str
    base_url: str | None = None
    api_key: str | None = None
    hosting_region: str = "unknown"
    data_retention_terms: str = "no_retention"
    training_terms: str = "no_training"
    approved_data_class: str = "local_only"
    allowed_upstream_providers: list[str] = Field(default_factory=list)
    budget_usd: float = 10.0
    rate_limit_rpm: int = 30
    timeout_sec: int = 30
    models: list[dict] = Field(default_factory=list)


class AIProviderOut(BaseModel):
    id: str
    name: str
    provider_type: str
    base_url: str | None
    enabled: bool
    admin_approved: bool
    hosting_region: str
    data_retention_terms: str
    training_terms: str
    approved_data_class: str
    allowed_upstream_providers: list[str]
    budget_usd: float
    spent_usd: float
    rate_limit_rpm: int
    timeout_sec: int
    models_cache: list[dict]

    model_config = {"from_attributes": True}


class AITaskRouteUpdate(BaseModel):
    model_chain: list[dict]
    requires_tool_calling: bool = False
    requires_structured_output: bool = True


class AIRedactPreviewRequest(BaseModel):
    text: str


class AITaskExecuteRequest(BaseModel):
    task_name: str
    prompt: str
    expected_keys: list[str] | None = None


@router.post("/providers", response_model=AIProviderOut, status_code=status.HTTP_201_CREATED)
async def create_ai_provider(
    body: AIProviderCreate,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    if body.provider_type not in SUPPORTED_PROVIDERS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported provider_type")

    is_local = body.approved_data_class == "local_only"
    provider = AIProvider(
        name=body.name,
        provider_type=body.provider_type,
        base_url=body.base_url or DEFAULT_PROVIDER_BASE_URLS.get(body.provider_type),
        api_key_enc=encrypt_secret(body.api_key) if body.api_key else None,
        enabled=is_local,
        admin_approved=is_local,  # External providers stay disabled until explicit admin approval
        hosting_region=body.hosting_region,
        data_retention_terms=body.data_retention_terms,
        training_terms=body.training_terms,
        approved_data_class=body.approved_data_class,
        allowed_upstream_providers=body.allowed_upstream_providers,
        budget_usd=body.budget_usd,
        rate_limit_rpm=body.rate_limit_rpm,
        timeout_sec=body.timeout_sec,
        models_cache=body.models,
    )
    db.add(provider)
    await db.flush()
    await record_audit(
        db,
        actor_id=admin.id,
        actor_role=admin.role,
        action="ai_provider.created",
        resource_type="ai_provider",
        resource_id=provider.id,
        details={"name": provider.name, "provider_type": provider.provider_type},  # Never log API key
    )
    await db.commit()
    await db.refresh(provider)
    return provider


@router.post("/providers/{provider_id}/approve", response_model=AIProviderOut)
async def approve_ai_provider(
    provider_id: str,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    provider = (await db.execute(select(AIProvider).where(AIProvider.id == provider_id))).scalar_one_or_none()
    if provider is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Provider not found")
    provider.admin_approved = True
    provider.enabled = True
    await record_audit(
        db,
        actor_id=admin.id,
        actor_role=admin.role,
        action="ai_provider.approved",
        resource_type="ai_provider",
        resource_id=provider.id,
    )
    await db.commit()
    await db.refresh(provider)
    return provider


@router.get("/providers", response_model=list[AIProviderOut])
async def list_ai_providers(
    _actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AIProvider).order_by(AIProvider.created_at.desc()))
    return list(res.scalars().all())


@router.post("/providers/{provider_id}/toggle", response_model=AIProviderOut)
async def toggle_ai_provider(
    provider_id: str,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    provider = (await db.execute(select(AIProvider).where(AIProvider.id == provider_id))).scalar_one_or_none()
    if provider is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Provider not found")
    if not provider.enabled and not provider.admin_approved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="External provider must be approved by an administrator before enabling.",
        )
    provider.enabled = not provider.enabled
    await record_audit(
        db,
        actor_id=admin.id,
        actor_role=admin.role,
        action="ai_provider.toggled",
        resource_type="ai_provider",
        resource_id=provider.id,
        details={"enabled": provider.enabled},
    )
    await db.commit()
    await db.refresh(provider)
    return provider


@router.post("/providers/{provider_id}/test")
async def test_ai_provider(
    provider_id: str,
    _admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    provider = (await db.execute(select(AIProvider).where(AIProvider.id == provider_id))).scalar_one_or_none()
    if provider is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Provider not found")
    base = (provider.base_url or DEFAULT_PROVIDER_BASE_URLS.get(provider.provider_type) or "").rstrip("/")
    if not base:
        return {"ok": False, "detail": "No base URL configured for this provider.", "models": provider.models_cache or []}

    headers: dict[str, str] = {}
    if provider.api_key_enc:
        try:
            api_key = decrypt_secret(provider.api_key_enc)
            if provider.provider_type == "anthropic":
                headers["x-api-key"] = api_key
            else:
                headers["Authorization"] = f"Bearer {api_key}"
        except Exception:
            pass

    models_url = f"{base}/models"
    try:
        async with httpx.AsyncClient(timeout=float(min(provider.timeout_sec, 10))) as client:
            resp = await client.get(models_url, headers=headers)
        if resp.status_code < 400:
            data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            raw_models = data.get("data", []) if isinstance(data, dict) else []
            fetched = [m.get("id") for m in raw_models if isinstance(m, dict) and m.get("id")]
            if fetched:
                provider.models_cache = fetched[:100]
                await db.commit()
            return {"ok": True, "status_code": resp.status_code, "models": provider.models_cache or []}
        return {"ok": False, "status_code": resp.status_code, "detail": f"HTTP {resp.status_code} from {models_url}"}
    except httpx.HTTPError as exc:
        return {"ok": False, "detail": f"Connection failed: {exc}"}


@router.get("/routes")
async def list_task_routes(
    _actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AITaskRoute).order_by(AITaskRoute.task_name.asc()))
    return [
        {
            "task_name": r.task_name,
            "model_chain": r.model_chain,
            "requires_tool_calling": r.requires_tool_calling,
            "requires_structured_output": r.requires_structured_output,
        }
        for r in res.scalars().all()
    ]


@router.put("/routes/{task_name}")
async def upsert_task_route(
    task_name: str,
    body: AITaskRouteUpdate,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: AsyncSession = Depends(get_db),
):
    route = (await db.execute(select(AITaskRoute).where(AITaskRoute.task_name == task_name))).scalar_one_or_none()
    if route is None:
        route = AITaskRoute(
            task_name=task_name,
            model_chain=body.model_chain,
            requires_tool_calling=body.requires_tool_calling,
            requires_structured_output=body.requires_structured_output,
        )
        db.add(route)
    else:
        route.model_chain = body.model_chain
        route.requires_tool_calling = body.requires_tool_calling
        route.requires_structured_output = body.requires_structured_output

    await record_audit(
        db,
        actor_id=admin.id,
        actor_role=admin.role,
        action="ai_route.updated",
        resource_type="ai_task_route",
        resource_id=task_name,
    )
    await db.commit()
    return {"task_name": task_name, "model_chain": route.model_chain}


@router.post("/redact-preview")
async def preview_redaction(
    body: AIRedactPreviewRequest,
    _actor: User = Depends(get_current_user),
):
    return {"redacted_text": redact_for_external_ai(body.text)}


@router.post("/execute")
async def execute_ai_task(
    body: AITaskExecuteRequest,
    actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
    gw: LiteLLMGatewayClient = Depends(get_litellm_client),
):
    route = (await db.execute(select(AITaskRoute).where(AITaskRoute.task_name == body.task_name))).scalar_one_or_none()
    if route is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task route not configured")

    providers = {p.id: p for p in (await db.execute(select(AIProvider))).scalars().all()}
    try:
        result = await gw.call_task(
            providers_by_id=providers,
            route=route,
            prompt=body.prompt,
            expected_keys=body.expected_keys,
        )
    except AIGatewayError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    used_provider = providers[result["provider_id"]]
    used_provider.spent_usd += result["cost_usd"]
    db.add(
        AIUsageLog(
            provider_id=used_provider.id,
            model_id=result["model"],
            task_name=body.task_name,
            prompt_tokens=result["prompt_tokens"],
            completion_tokens=result["completion_tokens"],
            cost_usd=result["cost_usd"],
        )
    )
    await db.commit()
    return result


@router.get("/usage")
async def get_ai_usage(
    _actor: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.AUDITOR)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(
            AIUsageLog.provider_id,
            AIUsageLog.model_id,
            AIUsageLog.task_name,
            func.sum(AIUsageLog.prompt_tokens).label("prompt_tokens"),
            func.sum(AIUsageLog.completion_tokens).label("completion_tokens"),
            func.sum(AIUsageLog.cost_usd).label("cost_usd"),
        ).group_by(AIUsageLog.provider_id, AIUsageLog.model_id, AIUsageLog.task_name)
    )
    return [dict(row._mapping) for row in res.all()]
