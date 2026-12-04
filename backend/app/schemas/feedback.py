from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class FeedbackCreate(BaseModel):
    scan_id: UUID
    is_correct: bool
    comment: str | None = Field(
        default=None,
        max_length=1000,
    )


class FeedbackResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_id: UUID
    user_id: UUID
    is_correct: bool
    comment: str | None
    created_at: datetime