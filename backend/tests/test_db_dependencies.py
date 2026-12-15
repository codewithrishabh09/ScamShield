from unittest.mock import AsyncMock

import pytest

from app.db.dependencies import get_db


class FakeSessionContext:
    def __init__(self, session):
        self.session = session

    async def __aenter__(self):
        return self.session

    async def __aexit__(self, exc_type, exc_value, traceback):
        return False


@pytest.mark.asyncio
async def test_get_db_yields_session_and_does_not_rollback_on_success(
    monkeypatch,
):
    session = AsyncMock()

    monkeypatch.setattr(
        "app.db.dependencies.AsyncSessionLocal",
        lambda: FakeSessionContext(session),
    )

    generator = get_db()

    yielded_session = await generator.__anext__()

    assert yielded_session is session
    session.rollback.assert_not_awaited()

    await generator.aclose()

    session.rollback.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_db_rolls_back_when_request_raises(monkeypatch):
    session = AsyncMock()

    monkeypatch.setattr(
        "app.db.dependencies.AsyncSessionLocal",
        lambda: FakeSessionContext(session),
    )

    generator = get_db()

    yielded_session = await generator.__anext__()

    assert yielded_session is session

    request_error = RuntimeError("request failed")

    with pytest.raises(RuntimeError, match="request failed"):
        await generator.athrow(request_error)

    session.rollback.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_db_preserves_original_exception_after_rollback(
    monkeypatch,
):
    session = AsyncMock()

    monkeypatch.setattr(
        "app.db.dependencies.AsyncSessionLocal",
        lambda: FakeSessionContext(session),
    )

    generator = get_db()

    await generator.__anext__()

    original_error = ValueError("original request error")

    with pytest.raises(ValueError) as exc_info:
        await generator.athrow(original_error)

    assert exc_info.value is original_error
    session.rollback.assert_awaited_once()