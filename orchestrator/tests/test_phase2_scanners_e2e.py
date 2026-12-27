import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from app.defectdojo import DefectDojoClient
from app.main import app
from app.routers.scans import get_defectdojo_client

# Allow importing worker_base for unit testing worker-side post-DNS check
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "workers" / "common"))
from worker_base import WorkerScopeError, verify_post_dns  # noqa: E402


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scan_type", "expected_parser", "sample_report", "filename"),
    [
        (
            "nmap",
            "Nmap Scan",
            '<?xml version="1.0"?><nmaprun scanner="nmap"><host><ports><port protocol="tcp" portid="3000"><state state="open"/></port></ports></host></nmaprun>',
            "nmap.xml",
        ),
        (
            "nuclei",
            "Nuclei Scan",
            '{"template-id":"http-missing-security-headers","info":{"name":"Missing Security Headers","severity":"info"},"matched-at":"http://lab-juice-shop:3000"}\n',
            "nuclei.jsonl",
        ),
        (
            "testssl",
            "Testssl Scan",
            '[{"id":"TLS1","severity":"LOW","finding":"TLS 1.0 offered"}]',
            "testssl.json",
        ),
    ],
)
async def test_phase2_scan_to_defectdojo_reimport_and_dedup(
    client,
    seeded_users,
    scan_type: str,
    expected_parser: str,
    sample_report: str,
    filename: str,
):
    _, admin_h = seeded_users["admin"]
    owner_a_u, _ = seeded_users["owner_a"]

    captured_calls: list[dict] = []

    async def mock_dd_handler(request: httpx.Request) -> httpx.Response:
        body_text = request.content.decode("utf-8", errors="ignore")
        captured_calls.append({"url": str(request.url), "body": body_text})
        # Simulate DefectDojo reimport deduplication: first call creates 1 finding, repeat returns same test id
        return httpx.Response(201, json={"test": 42, "finding_count": 1})

    app.dependency_overrides[get_defectdojo_client] = lambda: DefectDojoClient(
        base_url="http://mock-dd",
        api_token="test-token",
        transport=httpx.MockTransport(mock_dd_handler),
    )

    try:
        asset = (
            await client.post(
                "/api/v1/assets",
                headers=admin_h,
                json={"name": f"JuiceShop-{scan_type}", "target": "10.99.0.10", "owner_id": owner_a_u.id},
            )
        ).json()
        future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        await client.post(
            "/api/v1/scopes",
            headers=admin_h,
            json={
                "asset_id": asset["id"],
                "owner_id": owner_a_u.id,
                "auth_reference": "CHG-P2",
                "allowed_scan_types": [scan_type],
                "expires_at": future,
            },
        )

        # First scan + ingest
        s1 = (await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": scan_type})).json()
        ing1 = await client.post(
            f"/api/v1/scans/{s1['id']}/ingest",
            headers=admin_h,
            json={"status": "completed", "report_content": sample_report, "filename": filename},
        )
        assert ing1.status_code == 200
        assert ing1.json()["status"] == "completed"
        assert ing1.json()["defectdojo_test_id"] == 42
        assert ing1.json()["findings_count"] == 1

        # Repeat scan + ingest uses reimport-scan with skip_duplicates=true
        s2 = (await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": scan_type})).json()
        ing2 = await client.post(
            f"/api/v1/scans/{s2['id']}/ingest",
            headers=admin_h,
            json={"status": "completed", "report_content": sample_report, "filename": filename},
        )
        assert ing2.status_code == 200
        reimport_calls = [c for c in captured_calls if c["url"].endswith("/api/v2/reimport-scan/")]
        assert len(reimport_calls) == 2
        for call in reimport_calls:
            assert expected_parser in call["body"]
            assert "skip_duplicates" in call["body"]
            assert "close_old_findings" in call["body"]
    finally:
        app.dependency_overrides.pop(get_defectdojo_client, None)


def test_worker_post_dns_enforces_scope():
    assert verify_post_dns("10.99.0.10", ["10.99.0.0/24"]) == ["10.99.0.10/32"]
    with pytest.raises(WorkerScopeError):
        verify_post_dns("192.168.1.50", ["10.99.0.0/24"])
