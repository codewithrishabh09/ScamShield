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

MAX_SCORE = Decimal("100.00")
TWO_PLACES = Decimal("0.01")


def determine_verdict(score: Decimal) -> str:
    if score >= Decimal("80.00"):
        return "scam"

    if score >= Decimal("60.00"):
        return "high_risk"

    if score >= Decimal("30.00"):
        return "suspicious"

    return "likely_safe"


def calculate_risk(
    findings: list[DetectionFinding],
    extra_score: Decimal = Decimal("0"),
    extra_category: str | None = None,
) -> RiskResult:
    """Score findings and build a RiskResult.

    `findings` should already be deduplicated.
    `extra_score` / `extra_category` carry the optional ML signal.
    """
    rule_score = calculate_rule_score(findings)

    extra = max(Decimal(extra_score), Decimal("0")).quantize(TWO_PLACES)

    score = min(rule_score + extra, MAX_SCORE).quantize(TWO_PLACES)

    category = determine_category(findings)

    if category == "unknown" and extra_category:
        category = extra_category

    strongest = get_strongest_signal(findings)

    return RiskResult(
        risk_score=score,
        risk_level=get_risk_level(score),
        category=category,
        verdict=determine_verdict(score),
        rule_score=rule_score,
        extra_score=extra,
        signal_count=len(findings),
        strongest_signal=strongest.finding_type if strongest else None,
        category_scores=calculate_category_scores(findings),
    )