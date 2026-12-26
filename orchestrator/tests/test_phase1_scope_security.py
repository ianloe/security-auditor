from datetime import datetime, timedelta, timezone

import pytest

from app.scope_enforcer import ScopeViolationError, verify_worker_target_post_dns


@pytest.mark.asyncio
async def test_out_of_scope_and_fragile_refusals(client, seeded_users):
    _, admin_h = seeded_users["admin"]
    owner_a_u, _ = seeded_users["owner_a"]

    # 1. Asset with NO scope -> refused
    asset = (
        await client.post(
            "/api/v1/assets",
            headers=admin_h,
            json={"name": "Unscoped", "target": "10.10.0.5", "owner_id": owner_a_u.id},
        )
    ).json()
    r1 = await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nmap"})
    assert r1.status_code == 403

    # 2. Expired scope -> refused
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    await client.post(
        "/api/v1/scopes",
        headers=admin_h,
        json={
            "asset_id": asset["id"],
            "owner_id": owner_a_u.id,
            "auth_reference": "CHG-EXP",
            "allowed_scan_types": ["nmap"],
            "expires_at": past,
        },
    )
    r2 = await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nmap"})
    assert r2.status_code == 403

    # 3. Valid scope, disallowed scan type & intrusive without approval -> refused
    future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    scope = (
        await client.post(
            "/api/v1/scopes",
            headers=admin_h,
            json={
                "asset_id": asset["id"],
                "owner_id": owner_a_u.id,
                "auth_reference": "CHG-OK",
                "allowed_scan_types": ["nmap", "zap_active"],
                "expires_at": future,
            },
        )
    ).json()
    r3 = await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nuclei"})
    assert r3.status_code == 403

    r4 = await client.post(
        "/api/v1/scans",
        headers=admin_h,
        json={"asset_id": asset["id"], "scan_type": "zap_active", "intrusive_approved": False},
    )
    assert r4.status_code == 403

    # 4. Valid non-intrusive scan succeeds
    r5 = await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nmap"})
    assert r5.status_code == 201

    # 5. Revoked scope -> refused
    await client.post(f"/api/v1/scopes/{scope['id']}/revoke", headers=admin_h)
    r6 = await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nmap"})
    assert r6.status_code == 403

    # 6. Fragile system: discovery_only blocks nuclei, allows nmap; excluded blocks all
    fragile = (
        await client.post(
            "/api/v1/assets",
            headers=admin_h,
            json={
                "name": "PLC-1",
                "target": "10.20.0.10",
                "owner_id": owner_a_u.id,
                "fragile_mode": "discovery_only",
            },
        )
    ).json()
    await client.post(
        "/api/v1/scopes",
        headers=admin_h,
        json={
            "asset_id": fragile["id"],
            "owner_id": owner_a_u.id,
            "auth_reference": "CHG-PLC",
            "allowed_scan_types": ["nmap", "nuclei"],
            "expires_at": future,
        },
    )
    assert (
        await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": fragile["id"], "scan_type": "nuclei"})
    ).status_code == 403
    assert (
        await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": fragile["id"], "scan_type": "nmap"})
    ).status_code == 201


def test_worker_post_dns_blocks_out_of_scope_ip():
    # Hostname resolves to 192.168.99.50, which is outside 10.0.0.0/8
    with pytest.raises(ScopeViolationError):
        verify_worker_target_post_dns(
            target="https://app.internal.local/api",
            approved_cidr_or_ips=["10.0.0.0/8"],
            dns_resolver=lambda _host: ["192.168.99.50"],
        )

    # Hostname resolves inside 10.0.0.0/8 -> allowed
    ips = verify_worker_target_post_dns(
        target="https://app.internal.local/api",
        approved_cidr_or_ips=["10.0.0.0/8"],
        dns_resolver=lambda _host: ["10.1.2.3"],
    )
    assert ips == ["10.1.2.3"]


@pytest.mark.asyncio
async def test_global_stop_credentials_and_audit_chain(client, seeded_users):
    _, admin_h = seeded_users["admin"]
    owner_a_u, _ = seeded_users["owner_a"]

    # Create asset + scope + queued scan
    asset = (
        await client.post(
            "/api/v1/assets",
            headers=admin_h,
            json={"name": "Lab Target", "target": "10.30.0.5", "owner_id": owner_a_u.id},
        )
    ).json()
    future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    await client.post(
        "/api/v1/scopes",
        headers=admin_h,
        json={
            "asset_id": asset["id"],
            "owner_id": owner_a_u.id,
            "auth_reference": "CHG-LAB",
            "allowed_scan_types": ["nmap"],
            "expires_at": future,
        },
    )
    scan_resp = await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nmap"})
    assert scan_resp.status_code == 201

    # Trigger Global Stop
    stop_resp = await client.post("/api/v1/system/stop", headers=admin_h)
    assert stop_resp.status_code == 200
    assert stop_resp.json()["global_stop"] is True
    assert stop_resp.json()["stopped_scans"] == 1

    # New scan refused while stopped
    blocked = await client.post("/api/v1/scans", headers=admin_h, json={"asset_id": asset["id"], "scan_type": "nmap"})
    assert blocked.status_code == 403

    # Store credential — secret_payload never returned in API
    cred_resp = await client.post(
        "/api/v1/credentials",
        headers=admin_h,
        json={"name": "ssh-lynis", "cred_type": "ssh_key", "secret_payload": "SUPER_SECRET_KEY_MATERIAL"},
    )
    assert cred_resp.status_code == 201
    assert "SUPER_SECRET_KEY_MATERIAL" not in cred_resp.text
    list_creds = await client.get("/api/v1/credentials", headers=admin_h)
    assert "SUPER_SECRET_KEY_MATERIAL" not in list_creds.text

    # Verify append-only audit log hash chain
    verify_resp = await client.get("/api/v1/audit/verify", headers=admin_h)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["entries_verified"] >= 5
