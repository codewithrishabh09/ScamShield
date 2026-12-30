import uuid

import httpx
import pytest
import pytest_asyncio

from app.db.dependencies import get_db
from app.main import app
from app.models.threat_pattern import ThreatPattern
from app.models.user import User
from app.core.security import hash_password


class FakeRedis:
    async def incr(self, key: str) -> int:
        return 1

    async def expire(self, key: str, seconds: int) -> bool:
        return True


@pytest_asyncio.fixture
async def api_client(db_session):
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        yield client

    app.dependency_overrides.clear()


async def create_user(
    db_session,
    *,
    is_admin: bool,
) -> User:
    user = User(
        email=f"threat-api-{uuid.uuid4().hex}@example.com",
        password_hash=hash_password("StrongPassword123!"),
        full_name="Threat Pattern User",
        is_active=True,
        is_admin=is_admin,
    )

    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)

    return user


def make_token(user: User) -> str:
    from app.services.auth import generate_access_token

    return generate_access_token(user)


@pytest.mark.asyncio
async def test_list_threat_patterns_requires_authentication(
    api_client: httpx.AsyncClient,
):
    response = await api_client.get(
        "/api/v1/threat-patterns"
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_admin_can_create_threat_pattern(
    api_client: httpx.AsyncClient,
    db_session,
):
    admin = await create_user(
        db_session,
        is_admin=True,
    )

    token = make_token(admin)

    response = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "name": "test_admin_pattern",
            "category": "phishing",
            "pattern": r"\btest\s+scam\b",
            "severity": "high",
            "score_weight": 20,
            "description": "Test threat pattern.",
        },
    )

    assert response.status_code == 201

    data = response.json()

    assert data["name"] == "test_admin_pattern"
    assert data["category"] == "phishing"
    assert data["severity"] == "high"
    assert data["is_active"] is True


@pytest.mark.asyncio
async def test_non_admin_cannot_create_threat_pattern(
    api_client: httpx.AsyncClient,
    db_session,
):
    user = await create_user(
        db_session,
        is_admin=False,
    )

    token = make_token(user)

    response = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "name": "forbidden_pattern",
            "category": "phishing",
            "pattern": r"\btest\b",
            "severity": "medium",
            "score_weight": 10,
        },
    )

    assert response.status_code == 403

    data = response.json()

    assert data["error"]["code"] == "FORBIDDEN"


@pytest.mark.asyncio
async def test_invalid_regex_is_rejected(
    api_client: httpx.AsyncClient,
    db_session,
):
    admin = await create_user(
        db_session,
        is_admin=True,
    )

    token = make_token(admin)

    response = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "name": "invalid_regex_pattern",
            "category": "phishing",
            "pattern": "[invalid",
            "severity": "high",
            "score_weight": 20,
        },
    )

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_duplicate_name_is_rejected(
    api_client: httpx.AsyncClient,
    db_session,
):
    admin = await create_user(
        db_session,
        is_admin=True,
    )

    token = make_token(admin)

    payload = {
        "name": "duplicate_pattern",
        "category": "phishing",
        "pattern": r"\bduplicate\b",
        "severity": "medium",
        "score_weight": 10,
    }

    first = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json=payload,
    )

    assert first.status_code == 201

    second = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json=payload,
    )

    assert second.status_code == 409

    data = second.json()

    assert data["error"]["code"] == "RESOURCE_CONFLICT"


@pytest.mark.asyncio
async def test_admin_can_update_threat_pattern(
    api_client: httpx.AsyncClient,
    db_session,
):
    admin = await create_user(
        db_session,
        is_admin=True,
    )

    token = make_token(admin)

    create_response = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "name": "update_pattern",
            "category": "phishing",
            "pattern": r"\bupdate\b",
            "severity": "medium",
            "score_weight": 10,
        },
    )

    assert create_response.status_code == 201

    pattern_id = create_response.json()["id"]

    response = await api_client.patch(
        f"/api/v1/threat-patterns/{pattern_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "severity": "critical",
            "score_weight": 30,
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["severity"] == "critical"
    assert float(data["score_weight"]) == 30


@pytest.mark.asyncio
async def test_admin_can_deactivate_and_activate_pattern(
    api_client: httpx.AsyncClient,
    db_session,
):
    admin = await create_user(
        db_session,
        is_admin=True,
    )

    token = make_token(admin)

    create_response = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "name": "toggle_pattern",
            "category": "phishing",
            "pattern": r"\btoggle\b",
            "severity": "medium",
            "score_weight": 10,
        },
    )

    pattern_id = create_response.json()["id"]

    deactivate_response = await api_client.post(
        f"/api/v1/threat-patterns/{pattern_id}/deactivate",
        headers={
            "Authorization": f"Bearer {token}",
        },
    )

    assert deactivate_response.status_code == 200
    assert deactivate_response.json()["is_active"] is False

    activate_response = await api_client.post(
        f"/api/v1/threat-patterns/{pattern_id}/activate",
        headers={
            "Authorization": f"Bearer {token}",
        },
    )

    assert activate_response.status_code == 200
    assert activate_response.json()["is_active"] is True


@pytest.mark.asyncio
async def test_get_missing_threat_pattern_returns_404(
    api_client: httpx.AsyncClient,
    db_session,
):
    user = await create_user(
        db_session,
        is_admin=False,
    )

    token = make_token(user)

    response = await api_client.get(
        f"/api/v1/threat-patterns/{uuid.uuid4()}",
        headers={
            "Authorization": f"Bearer {token}",
        },
    )

    assert response.status_code == 404


@pytest.mark.asyncio
async def test_admin_can_delete_threat_pattern(
    api_client: httpx.AsyncClient,
    db_session,
):
    admin = await create_user(
        db_session,
        is_admin=True,
    )

    token = make_token(admin)

    create_response = await api_client.post(
        "/api/v1/threat-patterns",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "name": "delete_pattern",
            "category": "phishing",
            "pattern": r"\bdelete\b",
            "severity": "low",
            "score_weight": 5,
        },
    )

    assert create_response.status_code == 201

    pattern_id = create_response.json()["id"]

    response = await api_client.delete(
        f"/api/v1/threat-patterns/{pattern_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
    )

    assert response.status_code == 204