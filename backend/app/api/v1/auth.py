from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditAction
from app.core.audit_context import get_request_metadata
from app.db.dependencies import get_current_user, get_db
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from app.services.audit import create_audit_log
from app.services.auth import (
    authenticate_user,
    generate_access_token,
    get_user_by_email,
    register_user,
)


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    request: Request,
    payload: RegisterRequest,
    db: AsyncSession = Depends(get_db),
) -> User:
    existing_user = await get_user_by_email(
        db,
        payload.email,
    )

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = await register_user(
        db,
        full_name=payload.full_name,
        email=payload.email,
        password=payload.password,
    )

    client_ip, user_agent = get_request_metadata(request)

    await create_audit_log(
        db,
        user_id=user.id,
        action=AuditAction.USER_REGISTERED,
        resource_type="user",
        resource_id=user.id,
        ip_address=client_ip,
        user_agent=user_agent,
    )

    await db.commit()

    return user


@router.post(
    "/login",
    response_model=TokenResponse,
)
async def login(
    request: Request,
    payload: LoginRequest,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    user = await authenticate_user(
        db,
        email=payload.email,
        password=payload.password,
    )

    client_ip, user_agent = get_request_metadata(request)

    if user is None:
        await create_audit_log(
            db,
            user_id=None,
            action=AuditAction.USER_LOGIN_FAILED,
            resource_type="user",
            ip_address=client_ip,
            user_agent=user_agent,
        )

        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    await create_audit_log(
        db,
        user_id=user.id,
        action=AuditAction.USER_LOGIN,
        resource_type="user",
        resource_id=user.id,
        ip_address=client_ip,
        user_agent=user_agent,
    )

    await db.commit()

    access_token = generate_access_token(user)

    return TokenResponse(
        access_token=access_token,
    )


@router.get(
    "/me",
    response_model=UserResponse,
)
async def get_me(
    current_user: User = Depends(get_current_user),
) -> User:
    return current_user