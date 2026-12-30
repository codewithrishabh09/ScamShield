from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.dependencies import get_current_user, get_db, require_admin
from app.models.user import User
from app.schemas.threat_pattern import (
    ThreatPatternCreate,
    ThreatPatternListResponse,
    ThreatPatternResponse,
    ThreatPatternUpdate,
)
from app.services.threat_patterns import (
    create_threat_pattern,
    delete_threat_pattern,
    get_threat_pattern,
    list_threat_patterns,
    set_threat_pattern_active,
    update_threat_pattern,
)


router = APIRouter(
    prefix="/threat-patterns",
    tags=["Threat Patterns"],
)


@router.get(
    "",
    response_model=ThreatPatternListResponse,
)
async def list_patterns(
    page: int = Query(
        default=1,
        ge=1,
    ),
    page_size: int = Query(
        default=20,
        ge=1,
        le=100,
    ),
    category: str | None = Query(
        default=None,
    ),
    is_active: bool | None = Query(
        default=None,
    ),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ThreatPatternListResponse:
    patterns, total = await list_threat_patterns(
        db,
        page=page,
        page_size=page_size,
        category=category,
        is_active=is_active,
    )

    return ThreatPatternListResponse(
        items=patterns,
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
    )


@router.get(
    "/{pattern_id}",
    response_model=ThreatPatternResponse,
)
async def get_pattern(
    pattern_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ThreatPatternResponse:
    return await get_threat_pattern(
        db,
        pattern_id=pattern_id,
    )


@router.post(
    "",
    response_model=ThreatPatternResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_pattern(
    payload: ThreatPatternCreate,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ThreatPatternResponse:
    return await create_threat_pattern(
        db,
        name=payload.name,
        category=payload.category,
        pattern=payload.pattern,
        severity=payload.severity,
        score_weight=payload.score_weight,
        description=payload.description,
        user_id=current_user.id,
    )


@router.patch(
    "/{pattern_id}",
    response_model=ThreatPatternResponse,
)
async def update_pattern(
    pattern_id: UUID,
    payload: ThreatPatternUpdate,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ThreatPatternResponse:
    data = payload.model_dump(
        exclude_unset=True,
    )

    return await update_threat_pattern(
        db,
        pattern_id=pattern_id,
        user_id=current_user.id,
        **data,
    )


@router.post(
    "/{pattern_id}/activate",
    response_model=ThreatPatternResponse,
)
async def activate_pattern(
    pattern_id: UUID,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ThreatPatternResponse:
    return await set_threat_pattern_active(
        db,
        pattern_id=pattern_id,
        user_id=current_user.id,
        is_active=True,
    )


@router.post(
    "/{pattern_id}/deactivate",
    response_model=ThreatPatternResponse,
)
async def deactivate_pattern(
    pattern_id: UUID,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ThreatPatternResponse:
    return await set_threat_pattern_active(
        db,
        pattern_id=pattern_id,
        user_id=current_user.id,
        is_active=False,
    )


@router.delete(
    "/{pattern_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_pattern(
    pattern_id: UUID,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> None:
    await delete_threat_pattern(
        db,
        pattern_id=pattern_id,
        user_id=current_user.id,
    )