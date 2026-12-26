from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.defectdojo import DefectDojoClient
from app.main import app
from app.routers.scans import get_defectdojo_client


@pytest.mark.asyncio
async def test_phase4_prioritisation_sla_workflow_and_verification(client, seeded_users):
    _, admin_h = seeded_users["admin"]
    owner_a_u, owner_a_h = seeded_users["owner_a"]
    _, owner_b_h = seeded_users["owner_b"]

    async def mock_dd(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={"test": 77, "finding_count": 0})

    app.dependency_overrides[get_defectdojo_client] = lambda: DefectDojoClient(
        base_url="http://mock-dd",
        api_token="tok",
        transport=httpx.MockTransport(mock_dd),
    )

    try:
        # 1. Configurable SLAs
        sla_get = await client.get("/api/v1/sla", headers=admin_h)
        assert sla_get.json() == {"critical": 7, "high": 30, "medium": 90, "low": 180}
        sla_put = await client.put(
            "/api/v1/sla",
            headers=admin_h,
            json={"critical": 5, "high": 21, "medium": 60, "low": 120},
        )
        assert sla_put.status_code == 200

        # 2. Asset + Scope
        asset = (
            await client.post(
                "/api/v1/assets",
                headers=admin_h,
                json={"name": "Core-API", "target": "10.50.0.10", "owner_id": owner_a_u.id, "criticality": "critical"},
            )
        ).json()
        future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
        await client.post(
            "/api/v1/scopes",
            headers=admin_h,
            json={
                "asset_id": asset["id"],
                "owner_id": owner_a_u.id,
                "auth_reference": "CHG-P4",
                "allowed_scan_types": ["nuclei"],
                "expires_at": future,
            },
        )

        # 3. Create two findings: one KEV-listed Critical, one Medium -> check priority ordering & explanation
        f_crit = (
            await client.post(
                "/api/v1/findings",
                headers=admin_h,
                json={
                    "asset_id": asset["id"],
                    "scan_type": "nuclei",
                    "check_key": "CVE-2026-0001",
                    "title": "Critical RCE",
                    "severity": "critical",
                    "kev_listed": True,
                    "epss_score": 0.9,
                },
            )
        ).json()
        f_med = (
            await client.post(
                "/api/v1/findings",
                headers=admin_h,
                json={
                    "asset_id": asset["id"],
                    "scan_type": "nuclei",
                    "check_key": "http-headers",
                    "title": "Missing Headers",
                    "severity": "medium",
                    "kev_listed": False,
                    "epss_score": 0.05,
                },
            )
        ).json()

        assert f_crit["priority_score"] > f_med["priority_score"]
        assert "CISA KEV=listed" in f_crit["priority_explanation"]

        # Owner B cannot see or re-test Owner A's findings
        assert (await client.get("/api/v1/findings", headers=owner_b_h)).json() == []
        assert (await client.post(f"/api/v1/findings/{f_crit['id']}/retest", headers=owner_b_h)).status_code == 403

        # 4. Manual transition to verified_closed must be rejected
        bad_close = await client.patch(
            f"/api/v1/findings/{f_crit['id']}/status",
            headers=admin_h,
            json={"status": "verified_closed"},
        )
        assert bad_close.status_code == 400

        # Risk acceptance requires reason + expiry
        bad_ra = await client.patch(
            f"/api/v1/findings/{f_med['id']}/status",
            headers=admin_h,
            json={"status": "risk_accepted"},
        )
        assert bad_ra.status_code == 400
        ok_ra = await client.patch(
            f"/api/v1/findings/{f_med['id']}/status",
            headers=admin_h,
            json={"status": "risk_accepted", "risk_reason": "Compensating WAF", "risk_expires_at": future},
        )
        assert ok_ra.status_code == 200
        assert ok_ra.json()["risk_approver_id"] is not None

        # 5. Move Critical finding to fixed_awaiting_verification
        await client.patch(
            f"/api/v1/findings/{f_crit['id']}/status",
            headers=owner_a_h,
            json={"status": "fixed_awaiting_verification", "notes": "Patched in v2.1"},
        )

        # Trigger single-finding Re-test
        retest_scan = (await client.post(f"/api/v1/findings/{f_crit['id']}/retest", headers=owner_a_h)).json()

        # Failed re-test scan MUST NOT close the finding
        await client.post(
            f"/api/v1/scans/{retest_scan['id']}/ingest",
            headers=admin_h,
            json={"status": "failed", "error_message": "Target unreachable"},
        )
        after_fail = [x for x in (await client.get("/api/v1/findings", headers=owner_a_h)).json() if x["id"] == f_crit["id"]][0]
        assert after_fail["status"] == "fixed_awaiting_verification"

        # Successful re-test scan without CVE-2026-0001 closes it -> verified_closed
        retest_scan_2 = (await client.post(f"/api/v1/findings/{f_crit['id']}/retest", headers=owner_a_h)).json()
        await client.post(
            f"/api/v1/scans/{retest_scan_2['id']}/ingest",
            headers=admin_h,
            json={
                "status": "completed",
                "report_content": '{"info":"clean"}\n',
                "filename": "nuclei.jsonl",
                "detected_check_keys": [],
            },
        )
        after_pass = [x for x in (await client.get("/api/v1/findings", headers=owner_a_h)).json() if x["id"] == f_crit["id"]][0]
        assert after_pass["status"] == "verified_closed"
        assert after_pass["closed_at"] is not None

        # 6. Subsequent scan detects CVE-2026-0001 again -> reopens as regression
        scan_3 = (await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nuclei"})).json()
        await client.post(
            f"/api/v1/scans/{scan_3['id']}/ingest",
            headers=admin_h,
            json={
                "status": "completed",
                "report_content": '{"template-id":"CVE-2026-0001"}\n',
                "filename": "nuclei.jsonl",
                "detected_check_keys": ["CVE-2026-0001"],
            },
        )
        after_reg = [x for x in (await client.get("/api/v1/findings", headers=owner_a_h)).json() if x["id"] == f_crit["id"]][0]
        assert after_reg["status"] == "new"
        assert after_reg["is_regression"] is True
        assert after_reg["regression_count"] == 1
    finally:
        app.dependency_overrides.pop(get_defectdojo_client, None)
