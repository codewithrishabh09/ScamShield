from dataclasses import dataclass
from decimal import Decimal


@dataclass(frozen=True)
class RiskResult:
    risk_score: Decimal
    risk_level: str
    category: str
    verdict: str