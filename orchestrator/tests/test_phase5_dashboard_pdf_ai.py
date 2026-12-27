import hashlib
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.ai_gateway import LiteLLMGatewayClient, is_fallback_allowed, redact_for_external_ai
from app.config import settings
from app.main import app
from app.routers.ai import get_litellm_client


@pytest.mark.asyncio
async def test_dashboard_overview_and_never_scanned_coverage(client, seeded_users):
    _, admin_h = seeded_users["admin"]
    owner_a_u, owner_a_h = seeded_users["owner_a"]

    await client.post(
        "/api/v1/assets",
        headers=admin_h,
        json={"name": "Unscanned-DB", "target": "10.60.0.5", "owner_id": owner_a_u.id},
    )

    ov = (await client.get("/api/v1/dashboard/overview", headers=owner_a_h)).json()
    assert ov["unscanned_assets"] == 1
    assert "Incomplete Coverage" in ov["risk_status_plain_english"]

    cov = (await client.get("/api/v1/dashboard/coverage", headers=owner_a_h)).json()
    assert len(cov) == 1
    assert cov[0]["coverage_state"] == "never_scanned"


@pytest.mark.asyncio
async def test_dashboard_coverage_partial_and_host_compatibility(client, seeded_users, monkeypatch):
    _, admin_h = seeded_users["admin"]
    owner_a_u, owner_a_h = seeded_users["owner_a"]

    async def fake_reimport(*args, **kwargs):
        return {"test_id": 99, "findings_count": 2}

    monkeypatch.setattr("app.defectdojo.DefectDojoClient.reimport_scan", fake_reimport)

    asset = (
        await client.post(
            "/api/v1/assets",
            headers=admin_h,
            json={"name": "Linux-Host", "target": "10.0.5.150", "owner_id": owner_a_u.id},
        )
    ).json()
    from datetime import datetime, timedelta, timezone
    future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    sc_resp = await client.post(
        "/api/v1/scopes",
        headers=admin_h,
        json={
            "asset_id": asset["id"],
            "owner_id": owner_a_u.id,
            "auth_reference": "CHG-COV-1",
            "allowed_scan_types": ["nmap", "nuclei", "lynis"],
            "expires_at": future,
        },
    )
    assert sc_resp.status_code in (200, 201), sc_resp.text
    scan_resp = await client.post(
        "/api/v1/scans",
        headers=admin_h,
        json={"asset_id": asset["id"], "scan_type": "nmap"},
    )
    assert scan_resp.status_code in (200, 201), scan_resp.text
    scan = scan_resp.json()

    ing = await client.post(
        f"/api/v1/scans/{scan['id']}/ingest",
        headers=admin_h,
        json={"status": "completed", "report_content": "<nmaprun/>", "filename": "nmap.xml"},
    )
    assert ing.status_code == 200, ing.text

    cov = (await client.get("/api/v1/dashboard/coverage", headers=owner_a_h)).json()
    assert len(cov) == 1
    row = cov[0]
    assert row["coverage_state"] == "partial"
    assert row["completed_tests"] == 1
    assert row["applicable_tests"] == 3
    by_type = {t["scan_type"]: t for t in row["tests"]}
    assert by_type["nmap"]["can_run"] is True
    assert by_type["nmap"]["status"] == "completed"
    assert by_type["lynis"]["can_run"] is True
    assert by_type["lynis"]["status"] == "not_run"
    assert by_type["prowler"]["can_run"] is False
    assert by_type["semgrep"]["can_run"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("report_type", ["executive", "technical", "system_owner", "fix_progress"])
async def test_a4_pdf_reports_generation_and_hash(client, seeded_users, report_type: str):
    _, admin_h = seeded_users["admin"]
    owner_a_u, _ = seeded_users["owner_a"]

    asset = (
        await client.post(
            "/api/v1/assets",
            headers=admin_h,
            json={"name": f"Web-{report_type}", "target": "10.61.0.5", "owner_id": owner_a_u.id},
        )
    ).json()
    await client.post(
        "/api/v1/findings",
        headers=admin_h,
        json={
            "asset_id": asset["id"],
            "scan_type": "nuclei",
            "check_key": "tls-weak",
            "title": "Weak TLS",
            "severity": "high",
        },
    )

    gen = await client.post("/api/v1/reports/generate", headers=admin_h, json={"report_type": report_type})
    assert gen.status_code == 201
    rep = gen.json()
    assert len(rep["sha256_hash"]) == 64

    dl = await client.get(f"/api/v1/reports/{rep['id']}/download", headers=admin_h)
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/pdf"
    assert dl.content.startswith(b"%PDF")
    assert hashlib.sha256(dl.content).hexdigest() == rep["sha256_hash"]


def test_ai_redaction_and_fallback_rules():
    sample = "Host db01.internal.local (10.20.30.40) leaked AKIAIOSFODNN7EXAMPLE for alice@corp.example.com"
    redacted = redact_for_external_ai(sample)
    assert "db01.internal.local" not in redacted
    assert "10.20.30.40" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "alice@corp.example.com" not in redacted

    # Fallback from local_only to redacted or approved_external must be blocked
    assert is_fallback_allowed("local_only", "local_only") is True
    assert is_fallback_allowed("local_only", "redacted") is False
    assert is_fallback_allowed("local_only", "approved_external") is False
    assert is_fallback_allowed("approved_external", "redacted") is False
    assert is_fallback_allowed("redacted", "local_only") is True


@pytest.mark.asyncio
async def test_ai_gateway_approval_budget_capabilities_and_execution(client, seeded_users):
    _, admin_h = seeded_users["admin"]
    prev_ai = settings.ai_enabled
    settings.ai_enabled = True

    seen_prompts: list[str] = []

    async def mock_litellm(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_prompts.append(body["messages"][0]["content"])
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps({"summary": "Patch immediately", "steps": ["Upgrade"]})}}],
                "usage": {"prompt_tokens": 25, "completion_tokens": 15, "cost_usd": 0.01},
            },
        )

    app.dependency_overrides[get_litellm_client] = lambda: LiteLLMGatewayClient(
        base_url="http://mock-litellm",
        transport=httpx.MockTransport(mock_litellm),
    )

    try:
        # 1. External provider (Agnes AI) starts unapproved & disabled
        ext = (
            await client.post(
                "/api/v1/ai/providers",
                headers=admin_h,
                json={
                    "name": "agnes-ext",
                    "provider_type": "agnes_ai",
                    "api_key": "sk-agnes-secret",
                    "approved_data_class": "redacted",
                    "budget_usd": 0.01,
                    "models": [{"id": "agnes-1", "supports_tool_calling": False, "supports_structured_output": True}],
                },
            )
        ).json()
        assert ext["admin_approved"] is False
        assert ext["enabled"] is False
        assert "sk-agnes-secret" not in json.dumps(ext)

        # Route requires tool calling -> blocked on agnes-1
        await client.put(
            "/api/v1/ai/routes/finding_explanation",
            headers=admin_h,
            json={
                "model_chain": [{"provider_id": ext["id"], "model_id": "agnes-1"}],
                "requires_tool_calling": True,
                "requires_structured_output": True,
            },
        )
        # Approve provider
        await client.post(f"/api/v1/ai/providers/{ext['id']}/approve", headers=admin_h)

        cap_fail = await client.post(
            "/api/v1/ai/execute",
            headers=admin_h,
            json={"task_name": "finding_explanation", "prompt": "Explain 10.0.0.5"},
        )
        assert cap_fail.status_code == 400
        assert "tool calling" in cap_fail.json()["detail"]

        # Update route without tool_calling requirement -> succeeds with redaction
        await client.put(
            "/api/v1/ai/routes/finding_explanation",
            headers=admin_h,
            json={
                "model_chain": [{"provider_id": ext["id"], "model_id": "agnes-1"}],
                "requires_tool_calling": False,
                "requires_structured_output": True,
            },
        )
        ok_resp = await client.post(
            "/api/v1/ai/execute",
            headers=admin_h,
            json={
                "task_name": "finding_explanation",
                "prompt": "Explain finding on 10.0.0.5 with AKIAIOSFODNN7EXAMPLE",
                "expected_keys": ["summary", "steps"],
            },
        )
        assert ok_resp.status_code == 200
        data = ok_resp.json()
        assert data["ai_generated"] is True
        assert data["redacted"] is True
        assert "10.0.0.5" not in seen_prompts[0]
        assert "AKIAIOSFODNN7EXAMPLE" not in seen_prompts[0]

        # Second call exceeds $0.01 budget -> blocked
        budget_fail = await client.post(
            "/api/v1/ai/execute",
            headers=admin_h,
            json={"task_name": "finding_explanation", "prompt": "Explain again"},
        )
        assert budget_fail.status_code == 400
        assert "budget exceeded" in budget_fail.json()["detail"]
    finally:
        settings.ai_enabled = prev_ai
        app.dependency_overrides.pop(get_litellm_client, None)
