import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.transaction import commit_with_rollback
from app.models.analysis_result import AnalysisResult
from app.models.scan import Scan
from app.services.scan_lifecycle import (
    SCAN_STATUS_PENDING,
    SCAN_STATUS_FAILED,
    transition_scan,
)


async def create_scan(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    input_type: str,
    content: str,
) -> Scan:
    scan = Scan(
        user_id=user_id,
        input_type=input_type,
        content=content.strip(),
        status=SCAN_STATUS_PENDING,
        completed_at=None,
    )

    db.add(scan)

    await commit_with_rollback(db)
    await db.refresh(scan)

    return scan


async def mark_scan_failed(
    db: AsyncSession,
    *,
    scan_id: uuid.UUID,
) -> None:
    """
    Mark a scan as failed after the analysis pipeline raises an error.

    The analysis transaction is rolled back first. The failure state
    is then persisted in its own transaction.
    """
    await db.rollback()

    result = await db.execute(
        select(Scan).where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()

    if scan is None:
        return

    transition_scan(
        scan,
        target_status=SCAN_STATUS_FAILED,
        completed_at=datetime.now(timezone.utc),
    )

    await commit_with_rollback(db)


async def get_user_scan(
    db: AsyncSession,
    *,
    scan_id: uuid.UUID,
    user_id: uuid.UUID,
) -> Scan | None:
    result = await db.execute(
        select(Scan)
        .where(
            Scan.id == scan_id,
            Scan.user_id == user_id,
        )
        .options(selectinload(Scan.analysis_result))
        .execution_options(populate_existing=True)
    )

    return result.scalar_one_or_none()


async def get_user_scans(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    page: int,
    page_size: int,
    risk_level: str | None = None,
    category: str | None = None,
) -> tuple[list[Scan], int]:
    offset = (page - 1) * page_size

    filters = [
        Scan.user_id == user_id,
    ]

    if risk_level:
        filters.append(
            AnalysisResult.risk_level == risk_level
        )

    if category:
        filters.append(
            AnalysisResult.category == category
        )

    query = (
        select(Scan)
        .outerjoin(
            AnalysisResult,
            Scan.id == AnalysisResult.scan_id,
        )
        .where(*filters)
        .order_by(Scan.created_at.desc())
        .offset(offset)
        .limit(page_size)
    )

    count_query = (
        select(func.count(Scan.id))
        .outerjoin(
            AnalysisResult,
            Scan.id == AnalysisResult.scan_id,
        )
        .where(*filters)
    )

    total_result = await db.execute(count_query)
    total = total_result.scalar_one()

    result = await db.execute(query)

    scans = list(result.scalars().unique().all())

    return scans, total