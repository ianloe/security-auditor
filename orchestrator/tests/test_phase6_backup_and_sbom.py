import hashlib
import shutil
import tarfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.defectdojo import DefectDojoClient
from app.main import app
from app.models import Asset, FindingTracking, User, UserRole
from app.routers.scans import get_defectdojo_client
from app.security import hash_password


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scan_type", "expected_parser", "sample_report", "filename"),
    [
        ("prowler", "Prowler Scan", '[{"FindingTitle":"S3 Public"}]', "prowler.json"),
        ("openvas", "OpenVAS Parser", '<report id="1"></report>', "openvas.xml"),
    ],
)
async def test_phase6_optional_profiles_ingest(client, seeded_users, scan_type, expected_parser, sample_report, filename):
    _, admin_h = seeded_users["admin"]
    owner_a_u, _ = seeded_users["owner_a"]

    captured: list[str] = []

    async def mock_dd(request: httpx.Request) -> httpx.Response:
        captured.append(request.content.decode("utf-8", errors="ignore"))
        return httpx.Response(201, json={"test": 202, "finding_count": 1})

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
                json={"name": f"Opt-{scan_type}", "target": "10.70.0.5", "owner_id": owner_a_u.id},
            )
        ).json()
        future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        await client.post(
            "/api/v1/scopes",
            headers=admin_h,
            json={
                "asset_id": asset["id"],
                "owner_id": owner_a_u.id,
                "auth_reference": "CHG-P6",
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
        assert expected_parser in captured[0]
    finally:
        app.dependency_overrides.pop(get_defectdojo_client, None)


@pytest.mark.asyncio
async def test_phase6_backup_and_restore_roundtrip(tmp_path):
    db_path = tmp_path / "prod.db"
    backup_tar = tmp_path / "backup.tar.gz"

    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", future=True)
    from app.database import Base

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        u = User(
            username="backup_admin",
            email="b@internal.local",
            password_hash=hash_password("BackupPass1234!"),
            role=UserRole.ADMINISTRATOR.value,
        )
        s.add(u)
        await s.flush()
        a = Asset(name="BackedUpAsset", target="10.90.0.1", owner_id=u.id)
        s.add(a)
        await s.flush()
        s.add(
            FindingTracking(
                asset_id=a.id,
                scan_type="nmap",
                check_key="port-22",
                title="Open SSH",
                severity="low",
            )
        )
        await s.commit()
    await engine.dispose()

    # Backup
    with tarfile.open(backup_tar, "w:gz") as tar:
        tar.add(db_path, arcname="prod.db")
    expected_sha = hashlib.sha256(backup_tar.read_bytes()).hexdigest()

    # Simulate data loss
    db_path.unlink()
    assert not db_path.exists()

    # Verify checksum & restore
    assert hashlib.sha256(backup_tar.read_bytes()).hexdigest() == expected_sha
    with tarfile.open(backup_tar, "r:gz") as tar:
        tar.extract("prod.db", path=tmp_path)
    assert db_path.exists()

    # Verify restored records
    engine2 = create_async_engine(f"sqlite+aiosqlite:///{db_path}", future=True)
    factory2 = async_sessionmaker(engine2, expire_on_commit=False, class_=AsyncSession)
    async with factory2() as s2:
        assets = list((await s2.execute(select(Asset))).scalars().all())
        findings = list((await s2.execute(select(FindingTracking))).scalars().all())
        assert len(assets) == 1
        assert assets[0].name == "BackedUpAsset"
        assert len(findings) == 1
        assert findings[0].check_key == "port-22"
    await engine2.dispose()
