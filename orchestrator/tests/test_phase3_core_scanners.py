import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.defectdojo import DefectDojoClient
from app.main import app
from app.redactor import convert_betterleaks_to_generic_findings, redact_secrets
from app.routers.scans import get_defectdojo_client


def test_secret_redaction_patterns():
    raw = (
        "aws=AKIAIOSFODNN7EXAMPLE "
        "gh=ghp_1234567890abcdef1234567890abcdef1234 "
        "password='MySuperSecretPassword123!' "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcdefghijklmnop"
    )
    redacted = redact_secrets(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_1234567890abcdef" not in redacted
    assert "MySuperSecretPassword123!" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "[REDACTED" in redacted


def test_betterleaks_to_generic_findings_converter_redacts_secrets():
    raw_bl = json.dumps(
        [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS Access Key ID",
                "File": "config/prod.env",
                "StartLine": 14,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "Match": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
                "Commit": "abc1234",
            }
        ]
    )
    converted = convert_betterleaks_to_generic_findings(raw_bl)
    assert "AKIAIOSFODNN7EXAMPLE" not in converted
    parsed = json.loads(converted)
    assert len(parsed["findings"]) == 1
    f = parsed["findings"][0]
    assert f["title"] == "Secret Detected: aws-access-token in config/prod.env"
    assert f["severity"] == "High"
    assert f["line"] == 14
    assert len(f["unique_id_from_tool"]) == 32


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scan_type", "expected_parser", "sample_report", "filename"),
    [
        ("zap", "Zed Attack Proxy", '{"site":[{"alerts":[]}]}', "zap.json"),
        ("lynis", "Lynis", "lynis_version=3.1.7\nwarning[]=SSH-7408|Weak SSH config\n", "lynis-report.dat"),
        ("trivy", "Trivy Scan", '{"Results":[]}', "trivy.json"),
        ("semgrep", "Semgrep JSON Report", '{"results":[]}', "semgrep.json"),
        (
            "betterleaks",
            "Generic Findings Import",
            '[{"RuleID":"github-pat","File":".env","StartLine":3,"Secret":"ghp_1234567890abcdef1234567890abcdef1234"}]',
            "betterleaks.json",
        ),
        ("osv", "OSV Scanner", '{"results":[]}', "osv.json"),
    ],
)
async def test_phase3_remaining_core_scanners_ingest_and_redact(
    client,
    seeded_users,
    scan_type: str,
    expected_parser: str,
    sample_report: str,
    filename: str,
):
    _, admin_h = seeded_users["admin"]
    owner_a_u, _ = seeded_users["owner_a"]

    captured: list[str] = []

    async def mock_dd(request: httpx.Request) -> httpx.Response:
        captured.append(request.content.decode("utf-8", errors="ignore"))
        return httpx.Response(201, json={"test": 101, "finding_count": 1})

    app.dependency_overrides[get_defectdojo_client] = lambda: DefectDojoClient(
        base_url="http://mock-dd",
        api_token="tok",
        transport=httpx.MockTransport(mock_dd),
    )

    try:
        asset = (
            await client.post(
                "/api/v1/assets",
                headers=admin_h,
                json={"name": f"Target-{scan_type}", "target": "10.88.0.10", "owner_id": owner_a_u.id},
            )
        ).json()
        future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        await client.post(
            "/api/v1/scopes",
            headers=admin_h,
            json={
                "asset_id": asset["id"],
                "owner_id": owner_a_u.id,
                "auth_reference": "CHG-P3",
                "allowed_scan_types": [scan_type],
                "expires_at": future,
            },
        )
        scan = (await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": scan_type})).json()
        ing = await client.post(
            f"/api/v1/scans/{scan['id']}/ingest",
            headers=admin_h,
            json={"status": "completed", "report_content": sample_report, "filename": filename},
        )
        assert ing.status_code == 200
        assert ing.json()["status"] == "completed"
        assert expected_parser in captured[0]
        assert "ghp_1234567890abcdef" not in captured[0]
    finally:
        app.dependency_overrides.pop(get_defectdojo_client, None)
