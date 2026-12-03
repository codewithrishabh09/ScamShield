from collections import Counter
from types import SimpleNamespace


def build_dashboard_summary(scans):
    total_scans = len(scans)

    total_scams = sum(
        1
        for scan in scans
        if scan.analysis_result
        and scan.analysis_result.verdict == "scam"
    )

    risk_counts = Counter()

    for scan in scans:
        if scan.analysis_result:
            risk_counts[
                scan.analysis_result.risk_level
            ] += 1

    risk_distribution = SimpleNamespace(
        low=risk_counts.get("low", 0),
        medium=risk_counts.get("medium", 0),
        high=risk_counts.get("high", 0),
        critical=risk_counts.get("critical", 0),
    )

    category_counts = Counter()

    for scan in scans:
        if scan.analysis_result:
            category_counts[
                scan.analysis_result.category
            ] += 1

    categories = [
        SimpleNamespace(
            category=category,
            count=count,
        )
        for category, count in category_counts.most_common()
    ]

    recent_scans = sorted(
        scans,
        key=lambda scan: scan.created_at,
        reverse=True,
    )[:5]

    return SimpleNamespace(
        total_scans=total_scans,
        total_scams=total_scams,
        risk_distribution=risk_distribution,
        categories=categories,
        recent_scans=recent_scans,
    )