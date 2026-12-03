from datetime import datetime, timezone
from decimal import Decimal
from types import SimpleNamespace
from uuid import uuid4

from app.services.dashboard import build_dashboard_summary


def make_scan(
    *,
    risk_level: str,
    category: str,
    verdict: str,
    created_at: datetime | None = None,
):
    return SimpleNamespace(
        id=uuid4(),
        input_type="message",
        status="completed",
        created_at=created_at or datetime.now(timezone.utc),
        completed_at=created_at or datetime.now(timezone.utc),
        analysis_result=SimpleNamespace(
            risk_score=Decimal("75.00"),
            risk_level=risk_level,
            category=category,
            verdict=verdict,
            recommendation="Test recommendation",
            risk_findings=[],
        ),
        url_analysis=[],
    )


def test_empty_dashboard():
    result = build_dashboard_summary([])

    assert result.total_scans == 0
    assert result.total_scams == 0

    assert result.risk_distribution.low == 0
    assert result.risk_distribution.medium == 0
    assert result.risk_distribution.high == 0
    assert result.risk_distribution.critical == 0

    assert result.categories == []
    assert result.recent_scans == []


def test_risk_distribution():
    scans = [
        make_scan(
            risk_level="low",
            category="phishing",
            verdict="likely_safe",
        ),
        make_scan(
            risk_level="medium",
            category="phishing",
            verdict="suspicious",
        ),
        make_scan(
            risk_level="high",
            category="otp_scam",
            verdict="high_risk",
        ),
        make_scan(
            risk_level="critical",
            category="financial_scam",
            verdict="scam",
        ),
    ]

    result = build_dashboard_summary(scans)

    assert result.total_scans == 4

    assert result.risk_distribution.low == 1
    assert result.risk_distribution.medium == 1
    assert result.risk_distribution.high == 1
    assert result.risk_distribution.critical == 1


def test_scam_count():
    scans = [
        make_scan(
            risk_level="critical",
            category="phishing",
            verdict="scam",
        ),
        make_scan(
            risk_level="high",
            category="otp_scam",
            verdict="high_risk",
        ),
        make_scan(
            risk_level="critical",
            category="financial_scam",
            verdict="scam",
        ),
    ]

    result = build_dashboard_summary(scans)

    assert result.total_scans == 3
    assert result.total_scams == 2


def test_category_distribution():
    scans = [
        make_scan(
            risk_level="high",
            category="phishing",
            verdict="high_risk",
        ),
        make_scan(
            risk_level="critical",
            category="phishing",
            verdict="scam",
        ),
        make_scan(
            risk_level="high",
            category="otp_scam",
            verdict="high_risk",
        ),
    ]

    result = build_dashboard_summary(scans)

    categories = {
        item.category: item.count
        for item in result.categories
    }

    assert categories["phishing"] == 2
    assert categories["otp_scam"] == 1


def test_recent_scans_are_limited_to_five():
    scans = [
        make_scan(
            risk_level="low",
            category="phishing",
            verdict="likely_safe",
        )
        for _ in range(8)
    ]

    result = build_dashboard_summary(scans)

    assert len(result.recent_scans) == 5