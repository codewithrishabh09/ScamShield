from decimal import Decimal

from app.detectors.base import DetectionFinding
from app.risk.scoring import (
    calculate_category_scores,
    calculate_finding_score,
    calculate_rule_score,
    determine_category,
    get_risk_level,
    get_severity_multiplier,
    get_strongest_signal,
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


def create_finding(score: str) -> DetectionFinding:
    return make_finding(
        finding_type="test_pattern",
        severity="medium",
        score=score,
    )


# ---- Existing tests (kept) ----


def test_calculate_rule_score() -> None:
    findings = [
        create_finding("15.00"),
        create_finding("25.00"),
        create_finding("20.00"),
    ]

    score = calculate_rule_score(findings)

    assert score == Decimal("60.00")


def test_rule_score_is_capped_at_100() -> None:
    findings = [
        create_finding("50.00"),
        create_finding("40.00"),
        create_finding("30.00"),
    ]

    score = calculate_rule_score(findings)

    assert score == Decimal("100.00")


def test_risk_level_low() -> None:
    assert get_risk_level(Decimal("20.00")) == "low"


def test_risk_level_medium() -> None:
    assert get_risk_level(Decimal("30.00")) == "medium"


def test_risk_level_high() -> None:
    assert get_risk_level(Decimal("60.00")) == "high"


def test_risk_level_critical() -> None:
    assert get_risk_level(Decimal("80.00")) == "critical"


# ---- New tests ----


def test_severity_multiplier_is_case_insensitive() -> None:
    assert get_severity_multiplier("HIGH") == Decimal("1.15")
    assert get_severity_multiplier("critical") == Decimal("1.30")


def test_unknown_severity_uses_default_multiplier() -> None:
    assert get_severity_multiplier("unknown") == Decimal("1.00")


def test_calculate_finding_score_applies_severity() -> None:
    finding = make_finding(severity="critical", score="20")

    assert calculate_finding_score(finding) == Decimal("26.00")


def test_rule_score_is_bounded_to_100() -> None:
    findings = [
        make_finding(
            finding_type=f"signal_{index}",
            score="100",
            severity="critical",
        )
        for index in range(5)
    ]

    assert calculate_rule_score(findings) == Decimal("100.00")


def test_category_scores_aggregate_calibrated_scores() -> None:
    findings = [
        make_finding(
            finding_type="otp_request",
            category="otp_scam",
            severity="critical",
            score="25",
        ),
        make_finding(
            finding_type="urgent_language",
            category="phishing",
            severity="medium",
            score="15",
        ),
    ]

    scores = calculate_category_scores(findings)

    assert scores["otp_scam"] == Decimal("32.50")
    assert scores["phishing"] == Decimal("15.00")


def test_determine_category_prefers_stronger_category() -> None:
    findings = [
        make_finding(
            finding_type="weak_one",
            category="phishing",
            severity="low",
            score="5",
        ),
        make_finding(
            finding_type="strong_one",
            category="otp_scam",
            severity="critical",
            score="25",
        ),
    ]

    assert determine_category(findings) == "otp_scam"


def test_strongest_signal_returns_highest_calibrated_signal() -> None:
    findings = [
        make_finding(finding_type="weak", severity="low", score="10"),
        make_finding(finding_type="strong", severity="critical", score="20"),
    ]

    strongest = get_strongest_signal(findings)

    assert strongest is not None
    assert strongest.finding_type == "strong"


def test_risk_levels_remain_stable() -> None:
    assert get_risk_level(Decimal("0")) == "low"
    assert get_risk_level(Decimal("29.99")) == "low"
    assert get_risk_level(Decimal("30")) == "medium"
    assert get_risk_level(Decimal("59.99")) == "medium"
    assert get_risk_level(Decimal("60")) == "high"
    assert get_risk_level(Decimal("79.99")) == "high"
    assert get_risk_level(Decimal("80")) == "critical"