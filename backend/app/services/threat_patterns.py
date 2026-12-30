import re
from decimal import Decimal
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditAction
from app.core.exceptions import (
    ConflictError,
    InvalidInputError,
    ResourceNotFoundError,
)
from app.db.transaction import commit_with_rollback
from app.models.threat_pattern import ThreatPattern
from app.services.audit import create_audit_log


INITIAL_PATTERNS = [
    {
        "name": "urgent_language",
        "category": "phishing",
        "pattern": (
            r"\b(urgent|immediately|act now|do not delay|"
            r"within\s+\d+\s*(minutes?|hours?)|right away)\b"
        ),
        "severity": "medium",
        "score_weight": 15,
        "description": (
            "Detects language designed to create urgency "
            "and pressure the recipient into acting quickly."
        ),
    },
    {
        "name": "account_threat",
        "category": "account_takeover",
        "pattern": (
            r"\b(account|card|wallet|bank)\b.{0,80}"
            r"\b(blocked|suspended|deactivated|closed|locked)\b"
        ),
        "severity": "high",
        "score_weight": 20,
        "description": (
            "Detects threats involving account suspension "
            "or loss of access."
        ),
    },
    {
        "name": "otp_request",
        "category": "otp_scam",
        "pattern": (
            r"\b(otp|one[- ]time password|verification code|"
            r"security code)\b"
        ),
        "severity": "critical",
        "score_weight": 25,
        "description": (
            "Detects references to OTPs or verification codes "
            "that may indicate credential theft attempts."
        ),
    },
    {
        "name": "password_request",
        "category": "account_takeover",
        "pattern": (
            r"\b(password|passcode|pin|mpin|login credentials)\b"
        ),
        "severity": "critical",
        "score_weight": 25,
        "description": (
            "Detects requests or references to sensitive "
            "authentication credentials."
        ),
    },
    {
        "name": "financial_request",
        "category": "financial_scam",
        "pattern": (
            r"\b(send|transfer|pay|deposit|invest|"
            r"payment|money|amount|upi)\b"
        ),
        "severity": "high",
        "score_weight": 15,
        "description": (
            "Detects language associated with financial "
            "transactions or money movement."
        ),
    },
    {
        "name": "reward_bait",
        "category": "lottery_prize",
        "pattern": (
            r"\b(congratulations|won|winner|reward|"
            r"cashback|prize|lottery|gift|bonus)\b"
        ),
        "severity": "high",
        "score_weight": 15,
        "description": (
            "Detects reward or prize language commonly "
            "used in fraudulent messages."
        ),
    },
    {
        "name": "kyc_request",
        "category": "phishing",
        "pattern": (
            r"\b(kyc|know your customer)\b.{0,80}"
            r"\b(update|verify|complete|submit)\b"
        ),
        "severity": "high",
        "score_weight": 20,
        "description": (
            "Detects suspicious KYC verification language."
        ),
    },
    {
        "name": "click_link_request",
        "category": "phishing",
        "pattern": (
            r"\b(click|tap|open|visit)\b.{0,50}"
            r"\b(link|url|website|button)\b"
        ),
        "severity": "medium",
        "score_weight": 10,
        "description": (
            "Detects attempts to persuade users to open "
            "a link or website."
        ),
    },
    {
        "name": "job_offer_bait",
        "category": "job_scam",
        "pattern": (
            r"\b(job|work from home|part[- ]time|"
            r"salary|hiring|vacancy|employment)\b"
        ),
        "severity": "medium",
        "score_weight": 15,
        "description": (
            "Detects job-related language that may be "
            "associated with fraudulent employment offers."
        ),
    },
    {
        "name": "guaranteed_investment",
        "category": "investment_scam",
        "pattern": (
            r"\b(guaranteed|sure profit|risk[- ]free|"
            r"fixed return|double your money)\b"
        ),
        "severity": "critical",
        "score_weight": 25,
        "description": (
            "Detects unrealistic or guaranteed investment "
            "return claims."
        ),
    },
    {
        "name": "delivery_fee_request",
        "category": "delivery_scam",
        "pattern": (
            r"\b(delivery|courier|parcel|package)\b.{0,80}"
            r"\b(fee|charge|payment|pay|customs|shipping)\b"
        ),
        "severity": "high",
        "score_weight": 20,
        "description": (
            "Detects suspicious delivery or courier messages "
            "requesting payment or additional charges."
        ),
    },
    {
        "name": "loan_fee_request",
        "category": "loan_scam",
        "pattern": (
            r"\b(loan|personal loan|instant loan|credit)\b.{0,80}"
            r"\b(processing fee|advance fee|upfront fee|"
            r"deposit|registration fee|pay)\b"
        ),
        "severity": "high",
        "score_weight": 20,
        "description": (
            "Detects suspicious loan offers that request "
            "advance payments or processing fees."
        ),
    },
    {
        "name": "tech_support_scam",
        "category": "tech_support",
        "pattern": (
            r"\b(virus|malware|hacked|infected|security alert)\b"
            r".{0,80}"
            r"\b(support|technician|call|helpdesk|help desk)\b"
        ),
        "severity": "high",
        "score_weight": 20,
        "description": (
            "Detects technical support scam language involving "
            "fake security alerts or support contacts."
        ),
    },
    {
        "name": "remote_access_request",
        "category": "tech_support",
        "pattern": (
            r"\b(anydesk|teamviewer|remote desktop|"
            r"remote access|screen sharing|screen share)\b"
        ),
        "severity": "critical",
        "score_weight": 25,
        "description": (
            "Detects requests for remote device access that "
            "may enable unauthorized control."
        ),
    },
    {
        "name": "crypto_investment",
        "category": "crypto_scam",
        "pattern": (
            r"\b(crypto|cryptocurrency|bitcoin|ethereum|usdt)\b"
            r".{0,80}"
            r"\b(guaranteed|profit|return|double|investment|"
            r"fixed return)\b"
        ),
        "severity": "critical",
        "score_weight": 25,
        "description": (
            "Detects suspicious cryptocurrency investment claims "
            "promising unrealistic returns."
        ),
    },
    {
        "name": "impersonation_claim",
        "category": "impersonation",
        "pattern": (
            r"\b(official|bank officer|police officer|"
            r"government officer|rbi|income tax|customs|"
            r"support team)\b.{0,80}"
            r"\b(speaking|calling|contacting|message|"
            r"representing|on behalf)\b"
        ),
        "severity": "high",
        "score_weight": 20,
        "description": (
            "Detects language that may indicate impersonation "
            "of an authority or trusted organization."
        ),
    },
    {
        "name": "fake_support_contact",
        "category": "impersonation",
        "pattern": (
            r"\b(customer support|customer care|support number|"
            r"helpline|helpdesk|help desk)\b.{0,80}"
            r"\b(call|contact|whatsapp|telegram|message)\b"
        ),
        "severity": "high",
        "score_weight": 20,
        "description": (
            "Detects suspicious customer-support contact language "
            "commonly associated with fake support scams."
        ),
    },
]


async def seed_threat_patterns(
    db: AsyncSession,
) -> int:
    inserted = 0

    for pattern_data in INITIAL_PATTERNS:
        result = await db.execute(
            select(ThreatPattern).where(
                ThreatPattern.name == pattern_data["name"]
            )
        )

        existing = result.scalar_one_or_none()

        if existing:
            continue

        db.add(
            ThreatPattern(
                **pattern_data,
            )
        )

        inserted += 1

    await db.commit()

    return inserted


# ---- Validation helpers ----


def _normalize_name(name: str) -> str:
    value = name.strip()

    if not value:
        raise InvalidInputError(
            "Threat pattern name cannot be empty."
        )

    if len(value) > 150:
        raise InvalidInputError(
            "Threat pattern name cannot exceed 150 characters."
        )

    return value


def _normalize_category(category: str) -> str:
    value = category.strip()

    if not value:
        raise InvalidInputError(
            "Threat pattern category cannot be empty."
        )

    if len(value) > 50:
        raise InvalidInputError(
            "Threat pattern category cannot exceed 50 characters."
        )

    return value


def _validate_pattern(pattern: str) -> str:
    value = pattern.strip()

    if not value:
        raise InvalidInputError(
            "Threat pattern regex cannot be empty."
        )

    if len(value) > 500:
        raise InvalidInputError(
            "Threat pattern regex cannot exceed 500 characters."
        )

    # Reject invalid regex up front so it never reaches the detector
    try:
        re.compile(value)
    except re.error as exc:
        raise InvalidInputError(
            f"Invalid regular expression: {exc}."
        ) from exc

    return value


def _validate_severity(severity: str) -> str:
    value = severity.strip().lower()

    allowed = {
        "low",
        "medium",
        "high",
        "critical",
    }

    if value not in allowed:
        raise InvalidInputError(
            "Severity must be one of: low, medium, high, critical."
        )

    return value


def _validate_score_weight(score_weight: Decimal) -> Decimal:
    value = Decimal(str(score_weight))

    if value <= Decimal("0"):
        raise InvalidInputError(
            "Score weight must be greater than 0."
        )

    if value > Decimal("100"):
        raise InvalidInputError(
            "Score weight cannot exceed 100."
        )

    return value.quantize(Decimal("0.01"))


def _normalize_description(
    description: str | None,
) -> str | None:
    if description is None:
        return None

    value = description.strip()

    if len(value) > 1000:
        raise InvalidInputError(
            "Description cannot exceed 1000 characters."
        )

    return value or None


# ---- Queries ----


async def _get_pattern_by_id(
    db: AsyncSession,
    pattern_id: UUID,
) -> ThreatPattern:
    result = await db.execute(
        select(ThreatPattern).where(
            ThreatPattern.id == pattern_id
        )
    )

    pattern = result.scalar_one_or_none()

    if pattern is None:
        raise ResourceNotFoundError(
            "Threat pattern not found."
        )

    return pattern


async def list_threat_patterns(
    db: AsyncSession,
    *,
    page: int = 1,
    page_size: int = 20,
    category: str | None = None,
    is_active: bool | None = None,
) -> tuple[list[ThreatPattern], int]:
    if page < 1:
        raise InvalidInputError(
            "Page must be greater than or equal to 1."
        )

    if page_size < 1 or page_size > 100:
        raise InvalidInputError(
            "Page size must be between 1 and 100."
        )

    filters = []

    if category is not None:
        normalized_category = category.strip()

        if normalized_category:
            filters.append(
                ThreatPattern.category == normalized_category
            )

    if is_active is not None:
        filters.append(
            ThreatPattern.is_active == is_active
        )

    count_query = select(
        func.count(ThreatPattern.id)
    )

    if filters:
        count_query = count_query.where(*filters)

    count_result = await db.execute(count_query)
    total = count_result.scalar_one()

    query = select(ThreatPattern).order_by(
        ThreatPattern.created_at.desc(),
        ThreatPattern.name.asc(),
    )

    if filters:
        query = query.where(*filters)

    query = query.offset(
        (page - 1) * page_size
    ).limit(page_size)

    result = await db.execute(query)

    return list(result.scalars().all()), total


async def get_threat_pattern(
    db: AsyncSession,
    *,
    pattern_id: UUID,
) -> ThreatPattern:
    return await _get_pattern_by_id(
        db,
        pattern_id,
    )


async def _ensure_unique_name(
    db: AsyncSession,
    *,
    name: str,
    exclude_id: UUID | None = None,
) -> None:
    query = select(ThreatPattern).where(
        ThreatPattern.name == name
    )

    if exclude_id is not None:
        query = query.where(
            ThreatPattern.id != exclude_id
        )

    result = await db.execute(query)

    if result.scalar_one_or_none() is not None:
        raise ConflictError(
            "A threat pattern with this name already exists."
        )


# ---- Admin operations ----


async def create_threat_pattern(
    db: AsyncSession,
    *,
    name: str,
    category: str,
    pattern: str,
    severity: str,
    score_weight: Decimal,
    description: str | None,
    user_id: UUID,
) -> ThreatPattern:
    normalized_name = _normalize_name(name)
    normalized_category = _normalize_category(category)
    normalized_pattern = _validate_pattern(pattern)
    normalized_severity = _validate_severity(severity)
    normalized_score = _validate_score_weight(score_weight)
    normalized_description = _normalize_description(description)

    await _ensure_unique_name(
        db,
        name=normalized_name,
    )

    threat_pattern = ThreatPattern(
        name=normalized_name,
        category=normalized_category,
        pattern=normalized_pattern,
        severity=normalized_severity,
        score_weight=normalized_score,
        description=normalized_description,
        is_active=True,
    )

    db.add(threat_pattern)

    # Flush so threat_pattern.id exists for the audit record
    await db.flush()

    await create_audit_log(
        db,
        user_id=user_id,
        action=AuditAction.THREAT_PATTERN_CREATED,
        resource_type="threat_pattern",
        resource_id=threat_pattern.id,
        metadata={
            "name": threat_pattern.name,
            "category": threat_pattern.category,
            "severity": threat_pattern.severity,
        },
    )

    await commit_with_rollback(db)
    await db.refresh(threat_pattern)

    return threat_pattern


async def update_threat_pattern(
    db: AsyncSession,
    *,
    pattern_id: UUID,
    user_id: UUID,
    name: str | None = None,
    category: str | None = None,
    pattern: str | None = None,
    severity: str | None = None,
    score_weight: Decimal | None = None,
    description: str | None = None,
) -> ThreatPattern:
    threat_pattern = await _get_pattern_by_id(
        db,
        pattern_id,
    )

    if name is not None:
        normalized_name = _normalize_name(name)

        if normalized_name != threat_pattern.name:
            await _ensure_unique_name(
                db,
                name=normalized_name,
                exclude_id=pattern_id,
            )

        threat_pattern.name = normalized_name

    if category is not None:
        threat_pattern.category = _normalize_category(
            category
        )

    if pattern is not None:
        threat_pattern.pattern = _validate_pattern(
            pattern
        )

    if severity is not None:
        threat_pattern.severity = _validate_severity(
            severity
        )

    if score_weight is not None:
        threat_pattern.score_weight = _validate_score_weight(
            score_weight
        )

    if description is not None:
        threat_pattern.description = _normalize_description(
            description
        )

    await db.flush()

    await create_audit_log(
        db,
        user_id=user_id,
        action=AuditAction.THREAT_PATTERN_UPDATED,
        resource_type="threat_pattern",
        resource_id=threat_pattern.id,
        metadata={
            "name": threat_pattern.name,
        },
    )

    await commit_with_rollback(db)
    await db.refresh(threat_pattern)

    return threat_pattern


async def set_threat_pattern_active(
    db: AsyncSession,
    *,
    pattern_id: UUID,
    user_id: UUID,
    is_active: bool,
) -> ThreatPattern:
    threat_pattern = await _get_pattern_by_id(
        db,
        pattern_id,
    )

    threat_pattern.is_active = is_active

    await db.flush()

    action = (
        AuditAction.THREAT_PATTERN_ACTIVATED
        if is_active
        else AuditAction.THREAT_PATTERN_DEACTIVATED
    )

    await create_audit_log(
        db,
        user_id=user_id,
        action=action,
        resource_type="threat_pattern",
        resource_id=threat_pattern.id,
        metadata={
            "name": threat_pattern.name,
            "is_active": is_active,
        },
    )

    await commit_with_rollback(db)
    await db.refresh(threat_pattern)

    return threat_pattern


async def delete_threat_pattern(
    db: AsyncSession,
    *,
    pattern_id: UUID,
    user_id: UUID,
) -> None:
    threat_pattern = await _get_pattern_by_id(
        db,
        pattern_id,
    )

    resource_id = threat_pattern.id
    resource_name = threat_pattern.name

    await create_audit_log(
        db,
        user_id=user_id,
        action=AuditAction.THREAT_PATTERN_DELETED,
        resource_type="threat_pattern",
        resource_id=resource_id,
        metadata={
            "name": resource_name,
        },
    )

    await db.delete(threat_pattern)

    await commit_with_rollback(db)