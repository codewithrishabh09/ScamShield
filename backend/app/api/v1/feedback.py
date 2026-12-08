from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditAction
from app.core.audit_context import get_request_metadata
from app.db.dependencies import get_current_user, get_db
from app.models.user import User
from app.schemas.feedback import (
    FeedbackCreate,
    FeedbackResponse,
)
from app.services.audit import create_audit_log
from app.services.feedback import create_feedback


router = APIRouter(
    prefix="/feedback",
    tags=["Feedback"],
)


@router.post(
    "",
    response_model=FeedbackResponse,
    status_code=status.HTTP_201_CREATED,
)
async def submit_feedback(
    request: Request,
    payload: FeedbackCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FeedbackResponse:
    try:
        feedback = await create_feedback(
            db=db,
            user_id=current_user.id,
            scan_id=payload.scan_id,
            is_correct=payload.is_correct,
            comment=payload.comment,
        )

        client_ip, user_agent = get_request_metadata(request)

        await create_audit_log(
            db,
            user_id=current_user.id,
            action=AuditAction.FEEDBACK_CREATED,
            resource_type="feedback",
            resource_id=feedback.id,
            ip_address=client_ip,
            user_agent=user_agent,
            metadata={
                "is_correct": payload.is_correct,
            },
        )

        await db.commit()
        await db.refresh(feedback)

        return feedback

    except ValueError as exc:
        await db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc