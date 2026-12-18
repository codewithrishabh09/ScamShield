from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services import analysis


class FakeDB:
    def __init__(self):
        self.commit = AsyncMock()
        self.rollback = AsyncMock()


@pytest.mark.asyncio
async def test_analysis_transaction_uses_commit_with_rollback(
    monkeypatch,
):
    db = FakeDB()
    calls = []

    async def fake_commit_with_rollback(session):
        assert session is db
        calls.append("commit_with_rollback")

    monkeypatch.setattr(
        analysis,
        "commit_with_rollback",
        fake_commit_with_rollback,
    )

    scan = SimpleNamespace(
        id="test-scan-id",
        content="test content",
        status="pending",
        completed_at=None,
    )

    async def fake_detect_rules(db, content):
        return []

    monkeypatch.setattr(
        analysis,
        "detect_rules",
        fake_detect_rules,
    )

    monkeypatch.setattr(
        analysis,
        "analyze_content_urls",
        lambda content: [],
    )

    monkeypatch.setattr(
        analysis,
        "safe_classify",
        lambda content: None,
    )

    monkeypatch.setattr(
        analysis,
        "build_explanation",
        lambda risk_result, findings: SimpleNamespace(
            recommendation=SimpleNamespace(
                summary="No suspicious activity detected."
            ),
            summary="No suspicious activity detected.",
        ),
    )

    monkeypatch.setattr(
        analysis,
        "build_explanations",
        lambda findings: [],
    )

    monkeypatch.setattr(
        analysis,
        "calculate_risk",
        lambda findings, extra_score, extra_category: SimpleNamespace(
            risk_score=0,
            risk_level="low",
            category="unknown",
            verdict="likely_safe",
        ),
    )

    monkeypatch.setattr(
        analysis,
        "deduplicate_findings",
        lambda findings: findings,
    )

    added_objects = []

    def fake_add(obj):
        added_objects.append(obj)

    db.add = fake_add
    db.flush = AsyncMock()

    analysis_result = SimpleNamespace(id="analysis-id")

    monkeypatch.setattr(
        analysis,
        "AnalysisResult",
        lambda **kwargs: analysis_result,
    )

    db.refresh = AsyncMock()

    output = await analysis.analyze_scan(db, scan)

    assert output.analysis_result is analysis_result
    assert calls == ["commit_with_rollback"]

    db.commit.assert_not_awaited()
    db.rollback.assert_not_awaited()
    db.refresh.assert_awaited_once_with(analysis_result)

    assert scan.status == "completed"
    assert scan.completed_at is not None


@pytest.mark.asyncio
async def test_analysis_transaction_preserves_commit_failure(
    monkeypatch,
):
    db = FakeDB()

    class CommitFailure(Exception):
        pass

    commit_error = CommitFailure("analysis commit failed")

    async def fake_commit_with_rollback(session):
        assert session is db
        raise commit_error

    monkeypatch.setattr(
        analysis,
        "commit_with_rollback",
        fake_commit_with_rollback,
    )

    scan = SimpleNamespace(
        id="test-scan-id",
        content="test content",
        status="pending",
        completed_at=None,
    )

    async def fake_detect_rules(db, content):
        return []

    monkeypatch.setattr(
        analysis,
        "detect_rules",
        fake_detect_rules,
    )

    monkeypatch.setattr(
        analysis,
        "analyze_content_urls",
        lambda content: [],
    )

    monkeypatch.setattr(
        analysis,
        "safe_classify",
        lambda content: None,
    )

    monkeypatch.setattr(
        analysis,
        "build_explanation",
        lambda risk_result, findings: SimpleNamespace(
            recommendation=SimpleNamespace(
                summary="No suspicious activity detected."
            ),
            summary="No suspicious activity detected.",
        ),
    )

    monkeypatch.setattr(
        analysis,
        "build_explanations",
        lambda findings: [],
    )

    monkeypatch.setattr(
        analysis,
        "calculate_risk",
        lambda findings, extra_score, extra_category: SimpleNamespace(
            risk_score=0,
            risk_level="low",
            category="unknown",
            verdict="likely_safe",
        ),
    )

    monkeypatch.setattr(
        analysis,
        "deduplicate_findings",
        lambda findings: findings,
    )

    analysis_result = SimpleNamespace(id="analysis-id")

    monkeypatch.setattr(
        analysis,
        "AnalysisResult",
        lambda **kwargs: analysis_result,
    )

    db.add = lambda obj: None
    db.flush = AsyncMock()
    db.refresh = AsyncMock()

    with pytest.raises(CommitFailure) as exc_info:
        await analysis.analyze_scan(db, scan)

    assert exc_info.value is commit_error

    # The scan state was prepared for the transaction but must not
    # be interpreted as persisted until commit succeeds.
    assert scan.status == "completed"
    assert scan.completed_at is not None

    db.refresh.assert_not_awaited()


def test_analyze_scan_does_not_call_direct_db_commit():
    source_names = analysis.analyze_scan.__code__.co_names

    assert "commit" not in source_names
    assert "commit_with_rollback" in source_names
