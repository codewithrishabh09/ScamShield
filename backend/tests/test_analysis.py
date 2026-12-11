import uuid
from dataclasses import dataclass
from decimal import Decimal

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detectors.base import DetectionFinding
from app.models.analysis_result import AnalysisResult
from app.models.risk_finding import RiskFinding
from app.models.scan import Scan
from app.models.url_analysis import URLAnalysis
from app.models.user import User
from app.services import analysis
from app.services.analysis import (
    analyze_scan,
    calculate_ml_score,
    is_ml_signal_strong,
    safe_classify,
    serialize_signals,
)
from app.services.ml_classifier import MLClassification


@dataclass
class FakeSignal:
    signal_type: str
    title: str
    score_contribution: Decimal


@dataclass
class FakeURLResult:
    url: str
    domain: str
    is_https: bool
    is_suspicious: bool
    risk_score: Decimal
    signals: list


def make_rule_finding(
    *,
    finding_type: str = "test_phishing",
    category: str = "phishing",
    # "medium" has a 1.00 severity multiplier, so the score stays equal
    # to the raw weight and the arithmetic in the tests is easy to follow
    severity: str = "medium",
    score: str = "30.00",
) -> DetectionFinding:
    return DetectionFinding(
        pattern_name=finding_type,
        finding_type=finding_type,
        category=category,
        severity=severity,
        title="Test phishing indicator",
        description="Test phishing indicator detected.",
        evidence="verify your account",
        score_contribution=Decimal(score),
    )


def make_url_result(severity: str = "medium") -> FakeURLResult:
    signal = DetectionFinding(
        pattern_name="suspicious_url",
        finding_type="suspicious_url",
        category="phishing",
        severity=severity,
        title="Suspicious URL detected",
        description="The URL contains suspicious characteristics.",
        evidence="http://verify-account.example.click",
        score_contribution=Decimal("30.00"),
    )

    return FakeURLResult(
        url="http://verify-account.example.click",
        domain="verify-account.example.click",
        is_https=False,
        is_suspicious=True,
        risk_score=Decimal("30.00"),
        signals=[signal],
    )


async def create_test_user(db_session: AsyncSession) -> User:
    # scans.user_id is NOT NULL, so every scan needs a real user.
    # The outer transaction is rolled back after each test.
    user = User(
        email=f"analysis-test-{uuid.uuid4().hex[:8]}@example.com",
        password_hash="test-password-hash",
        full_name="Analysis Test User",
        is_active=True,
    )

    db_session.add(user)
    await db_session.flush()

    return user


async def create_test_scan(
    db_session: AsyncSession,
    content: str,
) -> Scan:
    user = await create_test_user(db_session)

    scan = Scan(
        user_id=user.id,
        input_type="message",
        content=content,
        status="pending",
    )

    db_session.add(scan)
    await db_session.flush()

    return scan


def patch_rules(monkeypatch: pytest.MonkeyPatch, findings: list) -> None:
    # detect_rules is awaited inside analyze_scan, so the fake must be async
    async def fake_detect_rules(db, content):
        return findings

    monkeypatch.setattr(analysis, "detect_rules", fake_detect_rules)


def test_ml_signal_is_strong_above_threshold() -> None:
    result = MLClassification(category="otp_scam", confidence=0.91)

    assert is_ml_signal_strong(result) is True


def test_ml_signal_is_weak_below_threshold() -> None:
    result = MLClassification(category="otp_scam", confidence=0.50)

    assert is_ml_signal_strong(result) is False


def test_ml_signal_is_weak_when_missing() -> None:
    assert is_ml_signal_strong(None) is False


def test_ml_score_scales_with_confidence() -> None:
    result = MLClassification(category="otp_scam", confidence=0.91)

    assert calculate_ml_score(result) == Decimal("18.20")


def test_ml_score_is_capped_at_max() -> None:
    result = MLClassification(category="otp_scam", confidence=1.0)

    assert calculate_ml_score(result) == Decimal("20.00")


def test_ml_score_is_zero_for_weak_or_missing_result() -> None:
    weak = MLClassification(category="otp_scam", confidence=0.40)

    assert calculate_ml_score(weak) == Decimal("0")
    assert calculate_ml_score(None) == Decimal("0")


def test_serialize_signals_converts_decimal_to_float() -> None:
    signals = [
        FakeSignal(
            signal_type="suspicious_tld",
            title="Suspicious domain extension",
            score_contribution=Decimal("30"),
        )
    ]

    serialized = serialize_signals(signals)

    assert serialized == [
        {
            "signal_type": "suspicious_tld",
            "title": "Suspicious domain extension",
            "score_contribution": 30.0,
        }
    ]


def test_safe_classify_returns_none_when_model_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_missing(text: str):
        raise FileNotFoundError

    monkeypatch.setattr(analysis, "classify_text", raise_missing)

    assert safe_classify("any text") is None


def test_safe_classify_returns_none_on_unexpected_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_error(text: str):
        raise RuntimeError("boom")

    monkeypatch.setattr(analysis, "classify_text", raise_error)

    assert safe_classify("any text") is None


@pytest.mark.asyncio
async def test_analyze_scan_integrates_rules_url_and_ml(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = await create_test_scan(
        db_session,
        "URGENT verify your account and click "
        "http://verify-account.example.click",
    )

    patch_rules(
        monkeypatch,
        [
            make_rule_finding(
                finding_type="account_threat",
                category="phishing",
                score="30.00",
            )
        ],
    )

    monkeypatch.setattr(
        analysis,
        "analyze_content_urls",
        lambda content: [make_url_result()],
    )

    monkeypatch.setattr(
        analysis,
        "classify_text",
        lambda text: MLClassification(
            category="phishing",
            confidence=0.95,
        ),
    )

    output = await analyze_scan(db_session, scan)

    # 30 (rule) + 30 (URL) + 19.00 (ML: 0.95 * 20) = 79.00
    assert output.analysis_result.risk_score == Decimal("79.00")
    assert output.analysis_result.risk_level == "high"
    assert output.analysis_result.category == "phishing"
    # risk_engine only returns "suspicious" (>= 60) or "likely_safe"
    assert output.analysis_result.verdict == "suspicious"
    assert (
        output.analysis_result.model_version
        == "rules-v1+url-v1+ml-tfidf-lr-v1"
    )

    assert scan.status == "completed"
    assert scan.completed_at is not None

    result = await db_session.execute(
        select(RiskFinding).where(
            RiskFinding.analysis_id == output.analysis_result.id
        )
    )

    findings = list(result.scalars().all())

    finding_types = {finding.finding_type for finding in findings}

    assert "account_threat" in finding_types
    assert "ml_classification" in finding_types
    # URL signals are stored on url_analysis.signals, not as risk_findings
    assert "suspicious_url" not in finding_types

    ml_findings = [
        finding
        for finding in findings
        if finding.finding_type == "ml_classification"
    ]

    assert len(ml_findings) == 1
    assert ml_findings[0].extra_metadata["model"] == (
        "tfidf-logistic-regression-v1"
    )
    assert ml_findings[0].extra_metadata["category"] == "phishing"
    assert ml_findings[0].extra_metadata["confidence"] == 0.95

    url_result = await db_session.execute(
        select(URLAnalysis).where(URLAnalysis.scan_id == scan.id)
    )

    url_analysis = url_result.scalar_one()

    assert url_analysis.domain == "verify-account.example.click"
    assert url_analysis.is_https is False
    assert url_analysis.is_suspicious is True
    assert url_analysis.risk_score == Decimal("30.00")
    assert url_analysis.signals[0]["finding_type"] == "suspicious_url"


@pytest.mark.asyncio
async def test_analyze_scan_continues_when_ml_fails(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = await create_test_scan(
        db_session,
        "Verify your account immediately.",
    )

    patch_rules(
        monkeypatch,
        [
            make_rule_finding(
                finding_type="account_threat",
                category="phishing",
                score="30.00",
            )
        ],
    )

    monkeypatch.setattr(
        analysis,
        "analyze_content_urls",
        lambda content: [],
    )

    def raise_ml_error(text: str):
        raise RuntimeError("ML service unavailable")

    monkeypatch.setattr(analysis, "classify_text", raise_ml_error)

    output = await analyze_scan(db_session, scan)

    assert scan.status == "completed"
    assert output.analysis_result.model_version == "rules-v1+url-v1"
    assert output.analysis_result.risk_score == Decimal("30.00")

    result = await db_session.execute(
        select(RiskFinding).where(
            RiskFinding.analysis_id == output.analysis_result.id
        )
    )

    findings = list(result.scalars().all())

    assert findings
    assert all(
        finding.finding_type != "ml_classification"
        for finding in findings
    )


@pytest.mark.asyncio
async def test_analyze_scan_applies_severity_multiplier(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = await create_test_scan(
        db_session,
        "Verify your account immediately.",
    )

    # A "high" severity finding is weighted 1.15x: 30.00 * 1.15 = 34.50
    patch_rules(
        monkeypatch,
        [
            make_rule_finding(
                finding_type="account_threat",
                category="phishing",
                severity="high",
                score="30.00",
            )
        ],
    )

    monkeypatch.setattr(
        analysis,
        "analyze_content_urls",
        lambda content: [],
    )

    def raise_ml_error(text: str):
        raise RuntimeError("ML service unavailable")

    monkeypatch.setattr(analysis, "classify_text", raise_ml_error)

    output = await analyze_scan(db_session, scan)

    assert output.analysis_result.risk_score == Decimal("34.50")
    assert output.analysis_result.risk_level == "medium"


@pytest.mark.asyncio
async def test_analyze_scan_ignores_weak_ml_signal(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = await create_test_scan(
        db_session,
        "Hello, have a nice day.",
    )

    patch_rules(monkeypatch, [])

    monkeypatch.setattr(
        analysis,
        "analyze_content_urls",
        lambda content: [],
    )

    monkeypatch.setattr(
        analysis,
        "classify_text",
        lambda text: MLClassification(
            category="phishing",
            confidence=0.40,
        ),
    )

    output = await analyze_scan(db_session, scan)

    assert scan.status == "completed"
    assert output.analysis_result.risk_score == Decimal("0.00")
    assert output.analysis_result.risk_level == "low"
    assert output.analysis_result.model_version == "rules-v1+url-v1"

    result = await db_session.execute(
        select(RiskFinding).where(
            RiskFinding.analysis_id == output.analysis_result.id
        )
    )

    assert list(result.scalars().all()) == []


@pytest.mark.asyncio
async def test_analyze_scan_persists_analysis_result(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = await create_test_scan(
        db_session,
        "This is a normal message.",
    )

    patch_rules(monkeypatch, [])

    monkeypatch.setattr(
        analysis,
        "analyze_content_urls",
        lambda content: [],
    )

    monkeypatch.setattr(
        analysis,
        "classify_text",
        lambda text: MLClassification(
            category="phishing",
            confidence=0.30,
        ),
    )

    output = await analyze_scan(db_session, scan)

    result = await db_session.execute(
        select(AnalysisResult).where(AnalysisResult.scan_id == scan.id)
    )

    persisted = result.scalar_one()

    assert persisted.id == output.analysis_result.id
    assert persisted.scan_id == scan.id
    assert persisted.risk_score == Decimal("0.00")
    assert persisted.risk_level == "low"
    assert persisted.category == "unknown"
    assert persisted.verdict == "likely_safe"
    assert persisted.recommendation