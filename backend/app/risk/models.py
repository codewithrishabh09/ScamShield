from dataclasses import dataclass, field
from decimal import Decimal


@dataclass(frozen=True)
class RiskResult:
    risk_score: Decimal
    risk_level: str
    category: str
    verdict: str

    # Risk-engine calibration metadata.
    # Defaults preserve compatibility with existing callers/tests.
    rule_score: Decimal = Decimal("0.00")
    extra_score: Decimal = Decimal("0.00")
    signal_count: int = 0
    strongest_signal: str | None = None
    category_scores: dict[str, Decimal] = field(default_factory=dict)