from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.audit import AuditAction
from app.core.audit_context import get_request_metadata
from app.db.dependencies import get_current_user, get_db
from app.models.user import User
from app.schemas.dashboard import DashboardSummaryResponse
from app.services.audit import create_audit_log
from app.services.dashboard import build_dashboard_summary


router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
)


@router.get(
    "/summary",
    response_model=DashboardSummaryResponse,
)
async def get_dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> DashboardSummaryResponse:
    result = await db.execute(
        select(User)
        .where(User.id == current_user.id)
        .options(
            selectinload(User.scans).selectinload(
                # type: ignore[attr-defined]
                User.scans.property.mapper.class_.analysis_result
            )
        )
    )

    user = result.scalar_one()

    summary = build_dashboard_summary(user.scans)

    return DashboardSummaryResponse(
        total_scans=summary.total_scans,
        total_scams=summary.total_scams,
        risk_distribution=summary.risk_distribution,
        categories=summary.categories,
        recent_scans=summary.recent_scans,
    )