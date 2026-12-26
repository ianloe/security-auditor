from datetime import datetime, timedelta, timezone

import pyotp
import pytest


@pytest.mark.asyncio
async def test_local_login_and_mfa_flow(client, seeded_users):
    # Login without MFA initially
    resp = await client.post("/api/v1/auth/login", json={"username": "admin1", "password": "AdminPass12345!"})
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Setup MFA
    setup_resp = await client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup_resp.status_code == 200
    secret = setup_resp.json()["secret"]

    # Verify MFA with valid TOTP
    code = pyotp.TOTP(secret).now()
    verify_resp = await client.post("/api/v1/auth/mfa/verify", headers=headers, json={"code": code})
    assert verify_resp.status_code == 200
    assert verify_resp.json()["mfa_enabled"] is True

    # Login without MFA code must now fail
    fail_resp = await client.post("/api/v1/auth/login", json={"username": "admin1", "password": "AdminPass12345!"})
    assert fail_resp.status_code == 401

    # Login with valid MFA code succeeds
    ok_resp = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin1", "password": "AdminPass12345!", "mfa_code": pyotp.TOTP(secret).now()},
    )
    assert ok_resp.status_code == 200


@pytest.mark.asyncio
async def test_oidc_config_disabled_by_default(client):
    resp = await client.get("/api/v1/auth/oidc/config")
    assert resp.status_code == 200
    assert resp.json()["enabled"] is False


@pytest.mark.asyncio
async def test_rbac_system_owner_isolation_and_readonly(client, seeded_users):
    admin_u, admin_h = seeded_users["admin"]
    owner_a_u, owner_a_h = seeded_users["owner_a"]
    owner_b_u, owner_b_h = seeded_users["owner_b"]
    _, ro_h = seeded_users["readonly"]

    # Read-only cannot create assets
    ro_resp = await client.post(
        "/api/v1/assets",
        headers=ro_h,
        json={"name": "Blocked", "target": "10.0.0.5", "owner_id": owner_a_u.id},
    )
    assert ro_resp.status_code == 403

    # Admin creates asset for owner_a and asset for owner_b
    a1 = (
        await client.post(
            "/api/v1/assets",
            headers=admin_h,
            json={"name": "App A", "target": "10.0.1.10", "owner_id": owner_a_u.id},
        )
    ).json()
    a2 = (
        await client.post(
            "/api/v1/assets",
            headers=admin_h,
            json={"name": "App B", "target": "10.0.2.20", "owner_id": owner_b_u.id},
        )
    ).json()

    # Approve scope for both
    future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    await client.post(
        "/api/v1/scopes",
        headers=admin_h,
        json={
            "asset_id": a1["id"],
            "owner_id": owner_a_u.id,
            "auth_reference": "CHG-1001",
            "allowed_scan_types": ["nmap"],
            "expires_at": future,
        },
    )
    await client.post(
        "/api/v1/scopes",
        headers=admin_h,
        json={
            "asset_id": a2["id"],
            "owner_id": owner_b_u.id,
            "auth_reference": "CHG-1002",
            "allowed_scan_types": ["nmap"],
            "expires_at": future,
        },
    )

    # owner_a sees only App A
    list_a = (await client.get("/api/v1/assets", headers=owner_a_h)).json()
    assert [x["id"] for x in list_a] == [a1["id"]]

    # owner_b cannot scan App A
    scan_cross = await client.post(
        "/api/v1/scans",
        headers=owner_b_h,
        json={"asset_id": a1["id"], "scan_type": "nmap"},
    )
    assert scan_cross.status_code == 403
