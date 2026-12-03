from dataclasses import dataclass

from app.detectors.base import DetectionFinding
from app.risk.models import RiskResult
from app.risk.recommendation import (
    Recommendation,
    build_recommendation,
)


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

    for finding in findings:
        reason = finding.description

        if finding.evidence:
            reason = (
                f"{reason} Evidence: "
                f"'{finding.evidence}'."
            )

        reasons.append(reason)

    if not reasons:
        reasons.append(
            "No suspicious indicators were detected "
            "by the current detection rules."
        )

    recommendation = build_recommendation(
        risk,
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