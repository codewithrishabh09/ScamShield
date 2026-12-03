from pydantic import BaseModel


class RiskDistribution(BaseModel):
    low: int
    medium: int
    high: int
    critical: int


class CategoryCount(BaseModel):
    category: str
    count: int


class DashboardSummaryResponse(BaseModel):
    total_scans: int
    total_scams: int
    risk_distribution: RiskDistribution
    categories: list[CategoryCount]
    recent_scans: list