import logging
import uuid
from dataclasses import asdict

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    status,
)
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditAction
from app.core.audit_context import get_request_metadata
from app.core.config import settings
from app.core.rate_limit import RateLimiter
from app.core.openapi import COMMON_ERROR_RESPONSES
from app.db.dependencies import get_current_user, get_db
from app.db.redis import get_redis
from app.models.user import User
from app.schemas.scan import (
    ALLOWED_INPUT_TYPES,
    ScanCreate,
    ScanDetailResponse,
    ScanListResponse,
)
from app.services.analysis import ScanAnalysisOutput, analyze_scan
from app.services.audit import create_audit_log
from app.services.scan import (
    create_scan,
    get_user_scan,
    get_user_scans,
    mark_scan_failed,
)


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/scans",
    tags=["Scans"],
)


def build_rate_limiter(redis: Redis) -> RateLimiter:
    return RateLimiter(
        redis,
        limit=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )


def build_scan_detail(
    scan,
    output: ScanAnalysisOutput | None = None,
) -> ScanDetailResponse:
    analysis = None

    if scan.analysis_result:
        analysis = {
            "risk_score": scan.analysis_result.risk_score,
            "risk_level": scan.analysis_result.risk_level,
            "category": scan.analysis_result.category,
            "verdict": scan.analysis_result.verdict,
            "recommendation": scan.analysis_result.recommendation,
            # Safe access: works whether or not Recommendation has a priority field
            "priority": (
                getattr(output.recommendation, "priority", None)
                if output
                else None
            ),
            "summary": output.risk_summary if output else None,
            "why": (
                [asdict(item) for item in output.explanations]
                if output
                else []
            ),
        }

    return ScanDetailResponse(
        id=scan.id,
        input_type=scan.input_type,
        content=scan.content,
        status=scan.status,
        created_at=scan.created_at,
        completed_at=scan.completed_at,
        analysis=analysis,
    )


@router.post(
    "",
    response_model=ScanDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Analyze a suspicious message or URL",
    description=(
        "Creates a scan for the authenticated user and runs the ScamShield "
        "analysis pipeline. The pipeline combines rule detection, URL "
        "analysis, machine-learning signals, risk scoring, and "
        "explainability."
    ),
    responses={
        **COMMON_ERROR_RESPONSES,
    },
)

async def create_new_scan(
    payload: ScanCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> ScanDetailResponse:
    input_type = payload.input_type.lower().strip()

    if input_type not in ALLOWED_INPUT_TYPES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "Unsupported input_type. "
                "Allowed values: message, url."
            ),
        )

    content = payload.content.strip()

    if not content:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Scan content cannot be empty.",
        )

    # Read ids up front: ORM objects expire after a commit
    user_id = current_user.id

    # Rate limit per user, checked before any scan row is created
    rate_limiter = build_rate_limiter(redis)

    allowed = await rate_limiter.is_allowed(
        f"user:{user_id}"
    )

    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
            headers={
                "Retry-After": str(
                    settings.rate_limit_window_seconds
                )
            },
        )

    scan = await create_scan(
        db,
        user_id=user_id,
        input_type=input_type,
        content=content,
    )

    scan_id = scan.id

    try:
        output = await analyze_scan(db, scan)
    except Exception:
        logger.exception("Scan analysis failed for scan %s", scan_id)
        await mark_scan_failed(db, scan_id=scan_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Scan analysis failed.",
        )

    scan = await get_user_scan(
        db,
        scan_id=scan_id,
        user_id=user_id,
    )

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Scan could not be loaded after analysis.",
        )

    # Build the response before the audit commit, which may expire ORM objects
    response = build_scan_detail(scan, output)

    client_ip, user_agent = get_request_metadata(request)

    await create_audit_log(
        db,
        user_id=user_id,
        action=AuditAction.SCAN_CREATED,
        resource_type="scan",
        resource_id=scan_id,
        ip_address=client_ip,
        user_agent=user_agent,
        metadata={
            "input_type": input_type,
        },
    )
    await db.commit()

    return response


@router.get(
    "",
    response_model=ScanListResponse,
    summary="List scan history",
    description=(
        "Returns paginated scan history belonging only to the authenticated "
        "user."
    ),
    responses={
        401: COMMON_ERROR_RESPONSES[401],
        422: COMMON_ERROR_RESPONSES[422],
    },
)

async def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    risk_level: str | None = Query(default=None),
    category: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ScanListResponse:
    scans, total = await get_user_scans(
        db,
        user_id=current_user.id,
        page=page,
        page_size=page_size,
        risk_level=risk_level,
        category=category,
    )

    return ScanListResponse(
        items=scans,
        page=page,
        page_size=page_size,
        total=total,
        pages=(total + page_size - 1) // page_size,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Get a scan",
    description=(
        "Returns a scan belonging to the authenticated user. "
        "A scan belonging to another user is intentionally reported "
        "as not found."
    ),
    responses={
        401: COMMON_ERROR_RESPONSES[401],
        404: COMMON_ERROR_RESPONSES[404],
        422: COMMON_ERROR_RESPONSES[422],
    },
)

async def get_scan(
    scan_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ScanDetailResponse:
    user_id = current_user.id

    scan = await get_user_scan(
        db,
        scan_id=scan_id,
        user_id=user_id,
    )

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found.",
        )

    # Ownership is confirmed above, so it is safe to record the view
    response = build_scan_detail(scan)

    client_ip, user_agent = get_request_metadata(request)

    await create_audit_log(
        db,
        user_id=user_id,
        action=AuditAction.SCAN_VIEWED,
        resource_type="scan",
        resource_id=scan_id,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    await db.commit()

    return response