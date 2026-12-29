from collections import Counter
from decimal import Decimal

from app.detectors.base import DetectionFinding


MAX_SCORE = Decimal("100.00")

SEVERITY_MULTIPLIERS = {
    "low": Decimal("0.75"),
    "medium": Decimal("1.00"),
    "high": Decimal("1.15"),
    "critical": Decimal("1.30"),
}

DEFAULT_MULTIPLIER = Decimal("1.00")


def get_severity_multiplier(severity: str) -> Decimal:
    """Return the configured multiplier for a finding severity."""
    return SEVERITY_MULTIPLIERS.get(
        severity.lower(),
        DEFAULT_MULTIPLIER,
    )


def calculate_finding_score(
    finding: DetectionFinding,
) -> Decimal:
    """Calculate the calibrated score contribution of one finding."""
    multiplier = get_severity_multiplier(finding.severity)

    return (
        finding.score_contribution * multiplier
    ).quantize(Decimal("0.01"))


def calculate_rule_score(
    findings: list[DetectionFinding],
) -> Decimal:
    """Calculate the total calibrated rule score.

    The result is deterministic and always bounded to 0-100.
    """
    total_score = Decimal("0")

    for finding in findings:
        total_score += calculate_finding_score(finding)

    return min(
        total_score.quantize(Decimal("0.01")),
        MAX_SCORE,
    )


def calculate_category_scores(
    findings: list[DetectionFinding],
) -> dict[str, Decimal]:
    """Aggregate calibrated finding scores by category."""
    category_scores: dict[str, Decimal] = {}

    for finding in findings:
        category = finding.category.strip()

        if not category:
            continue

        category_scores[category] = (
            category_scores.get(category, Decimal("0"))
            + calculate_finding_score(finding)
        )

    return {
        category: min(
            score.quantize(Decimal("0.01")),
            MAX_SCORE,
        )
        for category, score in category_scores.items()
    }


def get_risk_level(score: Decimal) -> str:
    """Map a numeric risk score to a stable risk level."""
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
    """Remove duplicate finding types while preserving first occurrence."""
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
    """Determine the strongest category from calibrated signals.

    Category score is used as the primary signal. Finding count is used
    as a deterministic tie-breaker.
    """
    if not findings:
        return "unknown"

    category_scores = calculate_category_scores(findings)

    category_counts = Counter(
        finding.category
        for finding in findings
        if finding.category.strip()
    )

    if not category_scores:
        return "unknown"

    return max(
        category_scores,
        key=lambda category: (
            category_scores[category],
            category_counts[category],
            category,
        ),
    )


def get_strongest_signal(
    findings: list[DetectionFinding],
) -> DetectionFinding | None:
    """Return the finding with the largest calibrated contribution."""
    if not findings:
        return None

    return max(
        findings,
        key=lambda finding: (
            calculate_finding_score(finding),
            get_severity_multiplier(finding.severity),
            finding.finding_type,
        ),
    )