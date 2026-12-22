import re
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detectors.base import DetectionFinding
from app.models.threat_pattern import ThreatPattern


MAX_PATTERN_LENGTH = 500
MAX_EVIDENCE_LENGTH = 500
MAX_EVIDENCE_MATCHES = 3


async def detect_rules(
    db: AsyncSession,
    content: str,
) -> list[DetectionFinding]:
    result = await db.execute(
        select(ThreatPattern).where(
            ThreatPattern.is_active.is_(True)
        )
    )

    patterns = result.scalars().all()

    findings: list[DetectionFinding] = []
    seen_pattern_names: set[str] = set()

    normalized_content = content.strip()

    for pattern in patterns:
        pattern_name = pattern.name.strip()

        if not pattern_name:
            continue

        if pattern_name in seen_pattern_names:
            continue

        normalized_pattern = _normalize_pattern(
            pattern.pattern
        )

        if normalized_pattern is None:
            continue

        compiled_pattern = _compile_pattern(
            normalized_pattern
        )

        if compiled_pattern is None:
            continue

        matches = list(
            compiled_pattern.finditer(normalized_content)
        )

        if not matches:
            continue

        evidence = _extract_evidence(matches)

        if not evidence:
            continue

        seen_pattern_names.add(pattern_name)

        findings.append(
            DetectionFinding(
                pattern_name=pattern_name,
                finding_type=pattern_name,
                category=pattern.category.strip(),
                severity=pattern.severity.strip(),
                title=_build_title(pattern_name),
                description=(
                    pattern.description.strip()
                    if pattern.description
                    else "Suspicious pattern detected."
                ),
                evidence=evidence,
                score_contribution=Decimal(
                    str(pattern.score_weight)
                ),
            )
        )

    return findings


def _normalize_pattern(
    pattern: str | None,
) -> str | None:
    if pattern is None:
        return None

    normalized = pattern.strip()

    if not normalized:
        return None

    if len(normalized) > MAX_PATTERN_LENGTH:
        return None

    return normalized


def _compile_pattern(
    pattern: str,
) -> re.Pattern[str] | None:
    try:
        return re.compile(
            pattern,
            flags=re.IGNORECASE,
        )
    except re.error:
        return None


def _extract_evidence(
    matches: list[re.Match[str]],
) -> str:
    evidence_parts: list[str] = []
    seen_evidence: set[str] = set()

    for match in matches[:MAX_EVIDENCE_MATCHES]:
        evidence = match.group(0).strip()

        if not evidence:
            continue

        evidence = evidence[:MAX_EVIDENCE_LENGTH]

        normalized_evidence = evidence.casefold()

        if normalized_evidence in seen_evidence:
            continue

        seen_evidence.add(normalized_evidence)
        evidence_parts.append(evidence)

    return " | ".join(evidence_parts)


def _build_title(pattern_name: str) -> str:
    titles = {
        "urgent_language": "Urgent language detected",
        "account_threat": "Account suspension threat detected",
        "otp_request": "OTP or verification code reference detected",
        "password_request": "Sensitive credential reference detected",
        "financial_request": "Financial transaction request detected",
        "reward_bait": "Reward or prize bait detected",
        "kyc_request": "KYC verification request detected",
        "click_link_request": "Link-click request detected",
        "job_offer_bait": "Job offer language detected",
        "guaranteed_investment": "Guaranteed investment claim detected",
        "delivery_fee_request": "Suspicious delivery payment request detected",
        "loan_fee_request": "Suspicious loan payment request detected",
        "tech_support_scam": "Suspicious technical support language detected",
        "remote_access_request": "Remote access request detected",
        "crypto_investment": "Suspicious cryptocurrency investment claim detected",
        "impersonation_claim": "Potential impersonation language detected",
        "fake_support_contact": "Suspicious customer support contact detected",
    }

    return titles.get(
        pattern_name,
        "Suspicious pattern detected",
    )