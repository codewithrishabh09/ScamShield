from decimal import Decimal

from app.detectors.base import DetectionFinding
from app.risk.models import RiskResult
from app.risk.scoring import (
    calculate_category_scores,
    calculate_rule_score,
    determine_category,
    get_risk_level,
    get_strongest_signal,
)

TWO_PLACES = Decimal("0.01")
MAX_SCORE = Decimal("100.00")


def determine_verdict(risk_score: Decimal) -> str:
    """Map a risk score to a 4-level verdict."""
    if risk_score >= Decimal("80"):
        return "scam"

    if risk_score >= Decimal("60"):
        return "high_risk"

    if risk_score >= Decimal("30"):
        return "suspicious"

    return "likely_safe"


def calculate_risk(
    findings: list[DetectionFinding],
    extra_score: Decimal = Decimal("0"),
    extra_category: str | None = None,
) -> RiskResult:
    rule_score = calculate_rule_score(findings)

    # Extra signals (for example ML) can only add risk, never reduce it
    extra = max(Decimal(extra_score), Decimal("0")).quantize(TWO_PLACES)

    risk_score = min(rule_score + extra, MAX_SCORE).quantize(TWO_PLACES)

    if findings:
        category = determine_category(findings)
    elif extra > 0 and extra_category:
        category = extra_category
    else:
        category = "unknown"

    strongest = get_strongest_signal(findings)

    return RiskResult(
        risk_score=risk_score,
        risk_level=get_risk_level(risk_score),
        category=category,
        verdict=determine_verdict(risk_score),
        rule_score=rule_score,
        extra_score=extra,
        signal_count=len(findings),
        strongest_signal=strongest.finding_type if strongest else None,
        category_scores=calculate_category_scores(findings),
    )