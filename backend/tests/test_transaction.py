from unittest.mock import AsyncMock

import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.db.transaction import commit_with_rollback


class CommitTestError(SQLAlchemyError):
    pass


@pytest.mark.asyncio
async def test_commit_with_rollback_commits_successfully():
    db = AsyncMock()

    await commit_with_rollback(db)

    db.commit.assert_awaited_once()
    db.rollback.assert_not_awaited()


@pytest.mark.asyncio
async def test_commit_with_rollback_rolls_back_on_sqlalchemy_error():
    db = AsyncMock()
    db.commit.side_effect = CommitTestError("database commit failed")

    with pytest.raises(CommitTestError, match="database commit failed"):
        await commit_with_rollback(db)

    db.commit.assert_awaited_once()
    db.rollback.assert_awaited_once()


@pytest.mark.asyncio
async def test_commit_with_rollback_does_not_swallow_database_error():
    db = AsyncMock()
    error = CommitTestError("constraint violation")
    db.commit.side_effect = error

    with pytest.raises(CommitTestError) as exc_info:
        await commit_with_rollback(db)

    assert exc_info.value is error
    db.rollback.assert_awaited_once()