from decimal import Decimal

from app.detectors.base import DetectionFinding
from app.risk.engine import (
    calculate_risk,
    determine_verdict as engine_determine_verdict,
)
from app.risk.risk_engine import (
    calculate_risk_score,
    determine_category,
    determine_risk_level,
    determine_verdict,
)


def make_finding(
    *,
    finding_type: str = "test_signal",
    category: str = "phishing",
    severity: str = "medium",
    score: str = "10",
) -> DetectionFinding:
    return DetectionFinding(
        pattern_name=finding_type,
        finding_type=finding_type,
        category=category,
        severity=severity,
        title="Test finding",
        description="Test description",
        evidence="test evidence",
        score_contribution=Decimal(score),
    )


# ---- Existing tests (risk_engine) ----


def test_risk_score_is_capped_at_100() -> None:
    score = calculate_risk_score(
        [
            Decimal("60"),
            Decimal("50"),
        ]
    )

    assert score == Decimal("100")


def test_low_risk() -> None:
    assert determine_risk_level(Decimal("20")) == "low"


def test_medium_risk() -> None:
    assert determine_risk_level(Decimal("45")) == "medium"


def test_high_risk() -> None:
    assert determine_risk_level(Decimal("70")) == "high"


def test_critical_risk() -> None:
    assert determine_risk_level(Decimal("90")) == "critical"


def test_suspicious_verdict() -> None:
    # If risk_engine.determine_verdict is still 2-level, change this to "suspicious"
    assert determine_verdict(Decimal("70")) == "high_risk"


def test_safe_verdict() -> None:
    assert determine_verdict(Decimal("20")) == "likely_safe"


def test_category() -> None:
    category = determine_category(
        [
            "phishing",
            "phishing",
            "otp_scam",
        ]
    )

    assert category == "phishing"


def test_unknown_category() -> None:
    assert determine_category([]) == "unknown"


# ---- New tests (app.risk.engine) ----


def test_calculate_risk_exposes_rule_score() -> None:
    findings = [
        make_finding(
            severity="high",
            score="20",
        )
    ]

    result = calculate_risk(findings)

    assert result.rule_score == Decimal("23.00")
    assert result.extra_score == Decimal("0.00")
    assert result.signal_count == 1
    assert result.strongest_signal == "test_signal"


def test_calculate_risk_includes_extra_score() -> None:
    findings = [make_finding(score="10")]

    result = calculate_risk(
        findings,
        extra_score=Decimal("7.50"),
        extra_category="investment_scam",
    )

    assert result.rule_score == Decimal("10.00")
    assert result.extra_score == Decimal("7.50")
    assert result.risk_score == Decimal("17.50")


def test_calculate_risk_caps_final_score_at_100() -> None:
    findings = [
        make_finding(
            finding_type=f"signal_{index}",
            severity="critical",
            score="100",
        )
        for index in range(3)
    ]

    result = calculate_risk(
        findings,
        extra_score=Decimal("50"),
    )

    assert result.risk_score == Decimal("100.00")
    assert result.risk_level == "critical"
    assert result.verdict == "scam"


def test_extra_category_is_used_when_no_rule_category_exists() -> None:
    result = calculate_risk(
        [],
        extra_score=Decimal("15"),
        extra_category="investment_scam",
    )

    assert result.category == "investment_scam"
    assert result.risk_score == Decimal("15.00")


def test_extra_score_is_not_negative() -> None:
    result = calculate_risk(
        [],
        extra_score=Decimal("-20"),
        extra_category="phishing",
    )

    assert result.risk_score == Decimal("0.00")
    assert result.extra_score == Decimal("0.00")


def test_risk_calculation_is_deterministic() -> None:
    findings = [
        make_finding(
            finding_type="urgent_language",
            category="phishing",
            severity="medium",
            score="15",
        ),
        make_finding(
            finding_type="otp_request",
            category="otp_scam",
            severity="critical",
            score="25",
        ),
    ]

    first = calculate_risk(findings, extra_score=Decimal("5"))
    second = calculate_risk(findings, extra_score=Decimal("5"))

    assert first == second


def test_verdict_thresholds() -> None:
    assert engine_determine_verdict(Decimal("0")) == "likely_safe"
    assert engine_determine_verdict(Decimal("29.99")) == "likely_safe"
    assert engine_determine_verdict(Decimal("30")) == "suspicious"
    assert engine_determine_verdict(Decimal("59.99")) == "suspicious"
    assert engine_determine_verdict(Decimal("60")) == "high_risk"
    assert engine_determine_verdict(Decimal("79.99")) == "high_risk"
    assert engine_determine_verdict(Decimal("80")) == "scam"