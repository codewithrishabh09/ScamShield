from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan import Scan
from app.models.user_feedback import UserFeedback


async def create_feedback(
    db: AsyncSession,
    user_id: UUID,
    scan_id: UUID,
    is_correct: bool,
    comment: str | None,
) -> UserFeedback:
    result = await db.execute(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.user_id == user_id,
        )
    )

    if result.scalar_one_or_none() is None:
        raise ValueError("Scan not found.")

    statement = (
        insert(UserFeedback)
        .values(
            scan_id=scan_id,
            user_id=user_id,
            is_correct=is_correct,
            comment=comment,
        )
        .on_conflict_do_update(
            constraint="uq_user_feedback_scan_user",
            set_={
                "is_correct": is_correct,
                "comment": comment,
            },
        )
        .returning(UserFeedback)
    )
    result = await db.execute(statement)
    return result.scalar_one()
