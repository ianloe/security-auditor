import json
import re

import httpx

from app.config import settings
from app.models import AIProvider, AITaskRoute
from app.redactor import redact_secrets

SUPPORTED_PROVIDERS = {
    "openrouter",
    "openai",
    "anthropic",
    "gemini",
    "deepseek",
    "glm",
    "kimi",
    "agnes_ai",
    "custom",
}

DEFAULT_PROVIDER_BASE_URLS = {
    "agnes_ai": "https://apihub.agnes-ai.com/v1",
}

# Higher rank = stricter/higher data-protection approval level
DATA_CLASS_RANK = {
    "local_only": 3,
    "approved_external": 2,
    "redacted": 1,
}

PII_AND_NET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
    (re.compile(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:internal|local|corp|lan)\b"), "[REDACTED_HOST]"),
]


class AIGatewayError(Exception):
    """Raised when an AI task cannot be executed safely or within policy."""


def redact_for_external_ai(text: str) -> str:
    """Redact secrets, credentials, PII, internal hostnames, and IP addresses."""
    result = redact_secrets(text)
    for pattern, replacement in PII_AND_NET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def is_fallback_allowed(primary_class: str, candidate_class: str) -> bool:
    """A fallback must NEVER move data to a provider with a lower approval level."""
    return DATA_CLASS_RANK.get(candidate_class, 0) >= DATA_CLASS_RANK.get(primary_class, 0)


def check_model_capabilities(provider: AIProvider, model_id: str, route: AITaskRoute) -> None:
    for m in provider.models_cache or []:
        if m.get("id") == model_id:
            if route.requires_tool_calling and not m.get("supports_tool_calling", False):
                raise AIGatewayError(f"Model '{model_id}' does not support tool calling required by '{route.task_name}'.")
            if route.requires_structured_output and not m.get("supports_structured_output", False):
                raise AIGatewayError(
                    f"Model '{model_id}' does not support structured output required by '{route.task_name}'."
                )
            return


class LiteLLMGatewayClient:
    def __init__(
        self,
        base_url: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or getattr(settings, "litellm_url", "http://litellm:4000")).rstrip("/")
        self.transport = transport

    async def call_task(
        self,
        *,
        providers_by_id: dict[str, AIProvider],
        route: AITaskRoute,
        prompt: str,
        expected_keys: list[str] | None = None,
    ) -> dict:
        if not settings.ai_enabled:
            raise AIGatewayError("AI layer is disabled.")

        chain = route.model_chain or []
        if not chain:
            raise AIGatewayError(f"No models configured for task '{route.task_name}'.")

        primary_provider = providers_by_id.get(chain[0]["provider_id"])
        if primary_provider is None:
            raise AIGatewayError("Primary provider not found.")
        required_class = primary_provider.approved_data_class

        last_err: str = "No eligible provider succeeded"
        for hop in chain:
            provider = providers_by_id.get(hop["provider_id"])
            model_id = hop["model_id"]
            if provider is None or not provider.enabled:
                continue
            if provider.approved_data_class != "local_only" and not provider.admin_approved:
                last_err = f"External provider '{provider.name}' is not admin-approved."
                continue
            if not is_fallback_allowed(required_class, provider.approved_data_class):
                last_err = (
                    f"Fallback blocked: '{provider.name}' ({provider.approved_data_class}) "
                    f"has lower approval than '{required_class}'."
                )
                continue
            if provider.spent_usd >= provider.budget_usd:
                last_err = f"Provider '{provider.name}' budget exceeded (${provider.spent_usd:.2f}/${provider.budget_usd:.2f})."
                continue

            check_model_capabilities(provider, model_id, route)

            safe_prompt = prompt if provider.approved_data_class == "local_only" else redact_for_external_ai(prompt)
            try:
                async with httpx.AsyncClient(transport=self.transport, timeout=float(provider.timeout_sec)) as client:
                    resp = await client.post(
                        f"{self.base_url}/v1/chat/completions",
                        json={
                            "model": f"{provider.provider_type}/{model_id}",
                            "messages": [{"role": "user", "content": safe_prompt}],
                            "response_format": {"type": "json_object"} if route.requires_structured_output else None,
                        },
                    )
                if resp.status_code != 200:
                    last_err = f"Gateway HTTP {resp.status_code}"
                    continue
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                parsed = json.loads(content) if route.requires_structured_output else {"text": content}
                if expected_keys:
                    missing = [k for k in expected_keys if k not in parsed]
                    if missing:
                        raise AIGatewayError(f"AI response failed schema validation; missing keys: {missing}")

                usage = data.get("usage", {})
                return {
                    "ai_generated": True,
                    "provider": provider.name,
                    "provider_id": provider.id,
                    "model": model_id,
                    "output": parsed,
                    "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                    "completion_tokens": int(usage.get("completion_tokens", 0)),
                    "cost_usd": float(usage.get("cost_usd", 0.0)),
                    "redacted": provider.approved_data_class != "local_only",
                }
            except AIGatewayError:
                raise
            except Exception as exc:
                last_err = str(exc)
                continue

        raise AIGatewayError(last_err)
