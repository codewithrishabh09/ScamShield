from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from app.services import scan as scan_service


class FakeDB:
    def __init__(self, scan=None):
        self.scan = scan or SimpleNamespace(
            status="pending",
            completed_at=None,
        )
        self.rollback = AsyncMock()
        self.execute = AsyncMock(
            return_value=SimpleNamespace(
                scalar_one_or_none=Mock(return_value=self.scan),
            ),
        )
        self.commit = AsyncMock()


@pytest.mark.asyncio
async def test_mark_scan_failed_rolls_back_before_updating_scan(
    monkeypatch,
):
    db = FakeDB()
    scan_id = "11111111-1111-1111-1111-111111111111"

    committed = Mock()

    async def fake_commit_with_rollback(session):
        assert session is db
        committed()
        await session.commit()

    monkeypatch.setattr(
        scan_service,
        "commit_with_rollback",
        fake_commit_with_rollback,
    )

    await scan_service.mark_scan_failed(
        db,
        scan_id=scan_id,
    )

    db.rollback.assert_awaited_once()
    db.execute.assert_awaited_once()
    committed.assert_called_once()
    db.commit.assert_awaited_once()

    statement = db.execute.await_args.args[0]

    compiled = str(
        statement.compile(
            compile_kwargs={"literal_binds": False},
        )
    )

    assert "SELECT scans." in compiled
    assert "scans.id = :id_1" in compiled
    assert statement.compile().params["id_1"] == scan_id
    assert db.scan.status == "failed"
    assert isinstance(db.scan.completed_at, datetime)
    assert db.scan.completed_at.tzinfo is not None


@pytest.mark.asyncio
async def test_mark_scan_failed_preserves_scan_id_filter(
    monkeypatch,
):
    db = FakeDB()
    scan_id = "22222222-2222-2222-2222-222222222222"

    async def fake_commit_with_rollback(session):
        await session.commit()

    monkeypatch.setattr(
        scan_service,
        "commit_with_rollback",
        fake_commit_with_rollback,
    )

    await scan_service.mark_scan_failed(
        db,
        scan_id=scan_id,
    )

    statement = db.execute.await_args.args[0]

    compiled = str(
        statement.compile(
            compile_kwargs={"literal_binds": False},
        )
    )

    assert "scans.id = :id_1" in compiled

    assert statement.compile().params["id_1"] == scan_id


@pytest.mark.asyncio
async def test_mark_scan_failed_commits_failed_state_after_rollback(
    monkeypatch,
):
    db = FakeDB()
    scan_id = "33333333-3333-3333-3333-333333333333"

    events = []

    async def fake_rollback():
        events.append("rollback")

    async def fake_execute(statement):
        events.append("update")
        return SimpleNamespace(
            scalar_one_or_none=Mock(return_value=db.scan),
        )

    async def fake_commit_with_rollback(session):
        events.append("commit")

    db.rollback = AsyncMock(side_effect=fake_rollback)
    db.execute = AsyncMock(side_effect=fake_execute)

    monkeypatch.setattr(
        scan_service,
        "commit_with_rollback",
        fake_commit_with_rollback,
    )

    await scan_service.mark_scan_failed(
        db,
        scan_id=scan_id,
    )

    assert events == [
        "rollback",
        "update",
        "commit",
    ]


@pytest.mark.asyncio
async def test_mark_scan_failed_does_not_use_original_pending_state(
    monkeypatch,
):
    db = FakeDB()
    scan_id = "44444444-4444-4444-4444-444444444444"

    async def fake_commit_with_rollback(session):
        pass

    monkeypatch.setattr(
        scan_service,
        "commit_with_rollback",
        fake_commit_with_rollback,
    )

    await scan_service.mark_scan_failed(
        db,
        scan_id=scan_id,
    )

    assert db.scan.status == "failed"
    assert db.scan.status != "pending"
    assert isinstance(db.scan.completed_at, datetime)


@pytest.mark.asyncio
async def test_mark_scan_failed_preserves_commit_failure(
    monkeypatch,
):
    db = FakeDB()
    scan_id = "55555555-5555-5555-5555-555555555555"

    class CommitFailure(Exception):
        pass

    commit_error = CommitFailure("database commit failed")

    async def fake_commit_with_rollback(session):
        raise commit_error

    monkeypatch.setattr(
        scan_service,
        "commit_with_rollback",
        fake_commit_with_rollback,
    )

    with pytest.raises(CommitFailure) as exc_info:
        await scan_service.mark_scan_failed(
            db,
            scan_id=scan_id,
        )

    assert exc_info.value is commit_error
    db.rollback.assert_awaited_once()
    db.execute.assert_awaited_once()
    assert db.scan.status == "failed"


def test_failed_scan_has_no_analysis_result_in_service_contract():
    """
    Failure recovery is responsible for the Scan state.

    AnalysisResult creation belongs to analyze_scan(), so this test
    documents the important contract: mark_scan_failed() itself never
    creates or modifies an AnalysisResult.
    """
    assert "AnalysisResult" not in scan_service.mark_scan_failed.__code__.co_names
