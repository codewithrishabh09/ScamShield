from decimal import Decimal

from app.detectors.base import DetectionFinding
from collections import Counter

SEVERITY_MULTIPLIERS = {
    "low": Decimal("0.75"),
    "medium": Decimal("1.00"),
    "high": Decimal("1.15"),
    "critical": Decimal("1.30"),
}

DEFAULT_MULTIPLIER = Decimal("1.00")


def calculate_rule_score(
    findings: list[DetectionFinding],
) -> Decimal:
    total_score = Decimal("0")

    for finding in findings:
        multiplier = SEVERITY_MULTIPLIERS.get(
            finding.severity.lower(),
            DEFAULT_MULTIPLIER,
        )

        total_score += finding.score_contribution * multiplier

    return min(
        total_score.quantize(Decimal("0.01")),
        Decimal("100.00"),
    )


def get_risk_level(score: Decimal) -> str:
    if score >= Decimal("80.00"):
        return "critical"

    if score >= Decimal("60.00"):
        return "high"

    if score >= Decimal("30.00"):
        return "medium"

    return "low"

def deduplicate_findings(
    findings: list[DetectionFinding],
) -> list[DetectionFinding]:
    seen: set[str] = set()
    unique_findings: list[DetectionFinding] = []

    for finding in findings:
        key = finding.finding_type

        if key in seen:
            continue

        seen.add(key)
        unique_findings.append(finding)

    return unique_findings

def determine_category(
    findings: list[DetectionFinding],
) -> str:
    if not findings:
        return "unknown"

    categories = Counter(
        finding.category
        for finding in findings
    )

    return categories.most_common(1)[0][0]