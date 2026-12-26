import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.database import Base, get_db
from app.main import app
from app.models import User, UserRole
from app.security import create_access_token, hash_password


@pytest_asyncio.fixture()
async def db_session(tmp_path):
    db_file = tmp_path / "test_orch.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with session_factory() as session:
        yield session

    await engine.dispose()


@pytest_asyncio.fixture()
async def client(db_session: AsyncSession):
    async def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest_asyncio.fixture()
async def seeded_users(db_session: AsyncSession) -> dict[str, tuple[User, dict[str, str]]]:
    users = {
        "admin": User(
            username="admin1",
            email="admin1@internal.local",
            password_hash=hash_password("AdminPass12345!"),
            role=UserRole.ADMINISTRATOR.value,
        ),
        "auditor": User(
            username="auditor1",
            email="auditor1@internal.local",
            password_hash=hash_password("AuditorPass123!"),
            role=UserRole.AUDITOR.value,
        ),
        "owner_a": User(
            username="ownera",
            email="ownera@internal.local",
            password_hash=hash_password("OwnerAPass1234!"),
            role=UserRole.SYSTEM_OWNER.value,
        ),
        "owner_b": User(
            username="ownerb",
            email="ownerb@internal.local",
            password_hash=hash_password("OwnerBPass1234!"),
            role=UserRole.SYSTEM_OWNER.value,
        ),
        "readonly": User(
            username="reader1",
            email="reader1@internal.local",
            password_hash=hash_password("ReaderPass1234!"),
            role=UserRole.READ_ONLY.value,
        ),
    }
    for u in users.values():
        db_session.add(u)
    await db_session.commit()
    for u in users.values():
        await db_session.refresh(u)

    return {
        k: (u, {"Authorization": f"Bearer {create_access_token(u.id, u.role)}"})
        for k, u in users.items()
    }
