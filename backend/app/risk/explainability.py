from dataclasses import dataclass
from decimal import Decimal

from app.detectors.base import DetectionFinding
from app.risk.models import RiskResult
from app.risk.recommendation import (
    Recommendation,
    build_recommendation,
)
from app.risk.scoring import calculate_finding_score


@dataclass(frozen=True)
class Explanation:
    summary: str
    reasons: list[str]
    recommendation: Recommendation


def build_explanation(
    risk: RiskResult,
    findings: list[DetectionFinding],
) -> Explanation:
    reasons: list[str] = []

    if findings:
        reasons.append(
            f"{risk.signal_count} detection signal"
            f"{'s' if risk.signal_count != 1 else ''} "
            "contributed to the risk assessment."
        )

    if risk.rule_score > Decimal("0"):
        reasons.append(
            f"Rule-based signals contributed "
            f"{risk.rule_score:.2f} risk points."
        )

    if risk.extra_score > Decimal("0"):
        reasons.append(
            f"Additional analysis contributed "
            f"{risk.extra_score:.2f} risk points."
        )

    if risk.strongest_signal:
        strongest = next(
            (
                finding
                for finding in findings
                if finding.finding_type == risk.strongest_signal
            ),
            None,
        )

        if strongest is not None:
            strongest_score = calculate_finding_score(
                strongest,
            )

            reasons.append(
                f"The strongest detected signal was "
                f"'{strongest.finding_type}', contributing "
                f"{strongest_score:.2f} points."
            )

    for finding in findings:
        reason = finding.description

        if finding.evidence:
            reason = (
                f"{reason} Evidence: "
                f"'{finding.evidence}'."
            )

        reasons.append(reason)

    if not findings and risk.extra_score <= Decimal("0"):
        reasons.append(
            "No suspicious indicators were detected "
            "by the current detection rules."
        )

    recommendation = build_recommendation(
        findings,
    )

    return Explanation(
        summary=_build_summary(risk),
        reasons=reasons,
        recommendation=recommendation,
    )


def _build_summary(risk: RiskResult) -> str:
    if risk.verdict == "scam":
        return (
            "Multiple strong indicators suggest that "
            "this content is likely a scam."
        )

    if risk.verdict == "high_risk":
        return (
            "Several suspicious indicators were detected. "
            "The content should be treated with high caution."
        )

    if risk.verdict == "suspicious":
        return (
            "Some suspicious indicators were detected. "
            "Independent verification is recommended."
        )

    return (
        "No significant scam indicators were detected "
        "by the current analysis."
    )