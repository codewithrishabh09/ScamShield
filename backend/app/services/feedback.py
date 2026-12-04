from uuid import UUID

from sqlalchemy import select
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

    result = await db.execute(
        select(UserFeedback).where(
            UserFeedback.scan_id == scan_id,
            UserFeedback.user_id == user_id,
        )
    )
    feedback = result.scalar_one_or_none()

    if feedback is None:
        feedback = UserFeedback(
            scan_id=scan_id,
            user_id=user_id,
            is_correct=is_correct,
            comment=comment,
        )
        db.add(feedback)
    else:
        feedback.is_correct = is_correct
        feedback.comment = comment

    await db.flush()
    return feedback
