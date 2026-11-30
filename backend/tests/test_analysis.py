from decimal import Decimal

from app.detectors.base import DetectionFinding
from app.services.analysis import (
    build_recommendation,
    determine_category,
    determine_verdict,
)


def create_finding(
    category: str,
    score: str,
) -> DetectionFinding:
    return DetectionFinding(
        pattern_name="test_pattern",
        finding_type="test_pattern",
        category=category,
        severity="high",
        title="Test finding",
        description="Test description",
        evidence="test evidence",
        score_contribution=Decimal(score),
    )


def test_determine_category_returns_most_common_category() -> None:
    findings = [
        create_finding("phishing", "15.00"),
        create_finding("phishing", "20.00"),
        create_finding("otp_scam", "25.00"),
    ]

    category = determine_category(findings)

    assert category == "phishing"


def test_determine_category_without_findings() -> None:
    category = determine_category([])

    assert category == "unknown"


def test_determine_verdict_likely_safe() -> None:
    assert (
        determine_verdict(Decimal("20.00"))
        == "likely_safe"
    )


def test_determine_verdict_suspicious() -> None:
    assert (
        determine_verdict(Decimal("30.00"))
        == "suspicious"
    )


def test_determine_verdict_high_risk() -> None:
    assert (
        determine_verdict(Decimal("60.00"))
        == "high_risk"
    )


def test_determine_verdict_scam() -> None:
    assert (
        determine_verdict(Decimal("80.00"))
        == "scam"
    )


def test_recommendation_for_critical_risk() -> None:
    recommendation = build_recommendation(
        Decimal("85.00"),
        [
            create_finding("otp_scam", "25.00"),
        ],
    )

    assert "Do not interact" in recommendation
    assert "OTP" in recommendation


def test_recommendation_for_high_risk() -> None:
    recommendation = build_recommendation(
        Decimal("65.00"),
        [
            create_finding("phishing", "20.00"),
        ],
    )

    assert "Do not share sensitive information" in recommendation


def test_recommendation_for_medium_risk() -> None:
    recommendation = build_recommendation(
        Decimal("40.00"),
        [
            create_finding("phishing", "15.00"),
        ],
    )

    assert "Verify the sender" in recommendation


def test_recommendation_for_low_risk_with_findings() -> None:
    recommendation = build_recommendation(
        Decimal("15.00"),
        [
            create_finding("phishing", "15.00"),
        ],
    )

    assert "No strong scam indicators" in recommendation


def test_recommendation_for_low_risk_without_findings() -> None:
    recommendation = build_recommendation(
        Decimal("0.00"),
        [],
    )

    assert "No significant scam indicators" in recommendation