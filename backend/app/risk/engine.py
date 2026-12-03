from decimal import Decimal

from app.detectors.base import DetectionFinding
from app.risk.models import RiskResult
from app.risk.scoring import (
    calculate_rule_score,
    determine_category,
    get_risk_level,
)

MAX_SCORE = Decimal("100.00")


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
    score = min(
        calculate_rule_score(findings) + extra_score,
        MAX_SCORE,
    ).quantize(Decimal("0.01"))

    category = determine_category(findings)

    if category == "unknown" and extra_category:
        category = extra_category

    return RiskResult(
        risk_score=score,
        risk_level=get_risk_level(score),
        category=category,
        verdict=determine_verdict(score),
    )