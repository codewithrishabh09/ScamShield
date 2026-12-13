import uuid

import httpx
import pytest
import pytest_asyncio
from redis.asyncio import Redis
from sqlalchemy import select

from app.db.dependencies import get_db
from app.db.redis import get_redis
from app.main import app
from app.models.analysis_result import AnalysisResult
from app.models.audit_log import AuditLog
from app.models.scan import Scan
from app.models.user import User


class FakeRedis:
    def __init__(self):
        self.values: dict[str, int] = {}
        self.expirations: dict[str, int] = {}

    async def incr(self, key: str) -> int:
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    async def expire(self, key: str, seconds: int) -> bool:
        self.expirations[key] = seconds
        return True


@pytest_asyncio.fixture
async def api_client(db_session):
    redis = FakeRedis()

    async def override_get_db():
        yield db_session

    async def override_get_redis():
        return redis

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_redis] = override_get_redis

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        yield client

    app.dependency_overrides.clear()


async def register_user(
    client: httpx.AsyncClient,
    *,
    full_name: str,
    email: str,
    password: str = "StrongPassword123!",
) -> dict:
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": full_name,
            "email": email,
            "password": password,
        },
    )

    assert response.status_code == 201

    return response.json()


async def login_user(
    client: httpx.AsyncClient,
    *,
    email: str,
    password: str = "StrongPassword123!",
) -> str:
    response = await client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": password,
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["access_token"]
    assert data["token_type"] == "bearer"

    return data["access_token"]


@pytest.mark.asyncio
async def test_auth_register_login_and_me(
    api_client: httpx.AsyncClient,
):
    email = f"api-auth-{uuid.uuid4().hex}@example.com"

    user = await register_user(
        api_client,
        full_name="ScamShield API User",
        email=email,
    )

    assert user["id"]
    assert user["full_name"] == "ScamShield API User"
    assert user["email"] == email

    token = await login_user(
        api_client,
        email=email,
    )

    response = await api_client.get(
        "/api/v1/auth/me",
        headers={
            "Authorization": f"Bearer {token}",
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["id"] == user["id"]
    assert data["email"] == email
    assert data["full_name"] == "ScamShield API User"


@pytest.mark.asyncio
async def test_protected_endpoints_require_authentication(
    api_client: httpx.AsyncClient,
):
    endpoints = [
        "/api/v1/auth/me",
        "/api/v1/scans",
        "/api/v1/dashboard/summary",
    ]

    for endpoint in endpoints:
        response = await api_client.get(endpoint)

        assert response.status_code == 401


@pytest.mark.asyncio
async def test_invalid_token_is_rejected(
    api_client: httpx.AsyncClient,
):
    response = await api_client.get(
        "/api/v1/auth/me",
        headers={
            "Authorization": "Bearer invalid-token",
        },
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_scan_validation(
    api_client: httpx.AsyncClient,
):
    email = f"api-validation-{uuid.uuid4().hex}@example.com"

    await register_user(
        api_client,
        full_name="Validation User",
        email=email,
    )

    token = await login_user(
        api_client,
        email=email,
    )

    headers = {
        "Authorization": f"Bearer {token}",
    }

    empty_content_response = await api_client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "input_type": "message",
            "content": "   ",
        },
    )

    assert empty_content_response.status_code == 422

    invalid_type_response = await api_client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "input_type": "email",
            "content": "This input type is not supported.",
        },
    )

    assert invalid_type_response.status_code == 422


@pytest.mark.asyncio
async def test_create_scan_runs_full_analysis_pipeline(
    api_client: httpx.AsyncClient,
    db_session,
):
    email = f"api-scan-{uuid.uuid4().hex}@example.com"

    user = await register_user(
        api_client,
        full_name="Scan API User",
        email=email,
    )

    token = await login_user(
        api_client,
        email=email,
    )

    response = await api_client.post(
        "/api/v1/scans",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "input_type": "message",
            "content": (
                "URGENT! Your bank account will be blocked. "
                "Verify your account immediately and send your OTP."
            ),
        },
    )

    assert response.status_code == 201

    data = response.json()

    assert data["id"]
    assert data["input_type"] == "message"
    assert data["status"] == "completed"
    assert data["completed_at"] is not None

    assert data["analysis"] is not None

    analysis = data["analysis"]

    assert 0 <= analysis["risk_score"] <= 100
    assert analysis["risk_level"] in {
        "low",
        "medium",
        "high",
        "critical",
    }
    assert analysis["category"]
    assert analysis["verdict"]
    assert analysis["recommendation"]

    assert isinstance(
        analysis["why"],
        list,
    )

    scan_id = uuid.UUID(data["id"])

    result = await db_session.execute(
        select(AnalysisResult).where(
            AnalysisResult.scan_id == scan_id
        )
    )

    analysis_result = result.scalar_one()

    assert analysis_result.model_version is not None

    assert "rules-v1" in analysis_result.model_version
    assert "url-v1" in analysis_result.model_version

    # The ML classifier should contribute when its confidence
    # crosses the configured threshold.
    #
    # We verify the persisted model version rather than assuming
    # a particular category from the tiny development dataset.
    assert (
        "ml-tfidf-lr-v1" in analysis_result.model_version
        or analysis_result.model_version == "rules-v1+url-v1"
    )

    user_result = await db_session.execute(
        select(User).where(
            User.email == email
        )
    )

    database_user = user_result.scalar_one()

    assert database_user.id == uuid.UUID(user["id"])

    scan_result = await db_session.execute(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.user_id == database_user.id,
        )
    )

    scan = scan_result.scalar_one()

    assert scan.status == "completed"


@pytest.mark.asyncio
async def test_get_scan_and_list_scans(
    api_client: httpx.AsyncClient,
):
    email = f"api-history-{uuid.uuid4().hex}@example.com"

    await register_user(
        api_client,
        full_name="History API User",
        email=email,
    )

    token = await login_user(
        api_client,
        email=email,
    )

    headers = {
        "Authorization": f"Bearer {token}",
    }

    create_response = await api_client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "input_type": "message",
            "content": (
                "Your KYC is incomplete. "
                "Update your account immediately."
            ),
        },
    )

    assert create_response.status_code == 201

    created_scan = create_response.json()
    scan_id = created_scan["id"]

    get_response = await api_client.get(
        f"/api/v1/scans/{scan_id}",
        headers=headers,
    )

    assert get_response.status_code == 200

    fetched_scan = get_response.json()

    assert fetched_scan["id"] == scan_id
    assert fetched_scan["status"] == "completed"
    assert fetched_scan["analysis"] is not None

    list_response = await api_client.get(
        "/api/v1/scans",
        headers=headers,
    )

    assert list_response.status_code == 200

    listing = list_response.json()

    assert listing["page"] == 1
    assert listing["page_size"] == 20
    assert listing["total"] >= 1
    assert listing["pages"] >= 1
    assert isinstance(listing["items"], list)

    assert any(
        item["id"] == scan_id
        for item in listing["items"]
    )


@pytest.mark.asyncio
async def test_scan_ownership_is_enforced(
    api_client: httpx.AsyncClient,
):
    owner_email = (
        f"api-owner-{uuid.uuid4().hex}@example.com"
    )
    other_email = (
        f"api-other-{uuid.uuid4().hex}@example.com"
    )

    await register_user(
        api_client,
        full_name="Scan Owner",
        email=owner_email,
    )

    await register_user(
        api_client,
        full_name="Other User",
        email=other_email,
    )

    owner_token = await login_user(
        api_client,
        email=owner_email,
    )

    other_token = await login_user(
        api_client,
        email=other_email,
    )

    create_response = await api_client.post(
        "/api/v1/scans",
        headers={
            "Authorization": f"Bearer {owner_token}",
        },
        json={
            "input_type": "message",
            "content": (
                "Congratulations you won a cash prize. "
                "Claim your reward immediately."
            ),
        },
    )

    assert create_response.status_code == 201

    scan_id = create_response.json()["id"]

    response = await api_client.get(
        f"/api/v1/scans/{scan_id}",
        headers={
            "Authorization": f"Bearer {other_token}",
        },
    )

    assert response.status_code == 404

    data = response.json()

    assert data == {
        "error": {
            "code": "RESOURCE_NOT_FOUND",
            "message": "Scan not found.",
            "details": None,
        }
    }


@pytest.mark.asyncio
async def test_api_operations_create_audit_logs(
    api_client: httpx.AsyncClient,
    db_session,
):
    email = f"api-audit-{uuid.uuid4().hex}@example.com"

    user = await register_user(
        api_client,
        full_name="Audit API User",
        email=email,
    )

    token = await login_user(
        api_client,
        email=email,
    )

    scan_response = await api_client.post(
        "/api/v1/scans",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={
            "input_type": "message",
            "content": (
                "Send your OTP to complete verification."
            ),
        },
    )

    assert scan_response.status_code == 201

    scan_id = uuid.UUID(
        scan_response.json()["id"]
    )

    await api_client.get(
        f"/api/v1/scans/{scan_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
    )

    result = await db_session.execute(
        select(AuditLog)
        .where(
            AuditLog.user_id == uuid.UUID(user["id"])
        )
        .order_by(AuditLog.created_at.asc())
    )

    audit_logs = result.scalars().all()

    actions = [
        audit_log.action
        for audit_log in audit_logs
    ]

    assert "user.registered" in actions
    assert "user.login" in actions
    assert "scan.created" in actions
    assert "scan.viewed" in actions