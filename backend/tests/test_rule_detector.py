from decimal import Decimal

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.detectors.rule_detector import (
    MAX_EVIDENCE_MATCHES,
    MAX_PATTERN_LENGTH,
    _build_title,
    detect_rules,
)
from app.models.threat_pattern import ThreatPattern


@pytest.mark.parametrize(
    "pattern_name,expected_title",
    [
        (
            "urgent_language",
            "Urgent language detected",
        ),
        (
            "account_threat",
            "Account suspension threat detected",
        ),
        (
            "otp_request",
            "OTP or verification code reference detected",
        ),
        (
            "reward_bait",
            "Reward or prize bait detected",
        ),
        (
            "delivery_fee_request",
            "Suspicious delivery payment request detected",
        ),
        (
            "remote_access_request",
            "Remote access request detected",
        ),
    ],
)
def test_build_title(
    pattern_name: str,
    expected_title: str,
) -> None:
    assert _build_title(pattern_name) == expected_title


@pytest.mark.asyncio
async def test_detect_rules_from_database(
    db_session: AsyncSession,
) -> None:
    db_session.add(
        ThreatPattern(
            name="test_otp_pattern",
            category="otp_scam",
            pattern=r"\btestotp\b",
            severity="high",
            score_weight=Decimal("25.00"),
            description="Test OTP pattern.",
            is_active=True,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "Please share your testotp with us.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_otp_pattern"
    ]

    assert len(matching_findings) == 1

    finding = matching_findings[0]

    assert finding.finding_type == "test_otp_pattern"
    assert finding.category == "otp_scam"
    assert finding.severity == "high"
    assert finding.evidence == "testotp"
    assert finding.score_contribution == Decimal("25.00")


@pytest.mark.asyncio
async def test_detect_rules_is_case_insensitive(
    db_session: AsyncSession,
) -> None:
    db_session.add(
        ThreatPattern(
            name="test_case_pattern",
            category="phishing",
            pattern=r"\burgent\b",
            severity="medium",
            score_weight=Decimal("10.00"),
            description="Case-insensitive test.",
            is_active=True,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "URGENT action is required.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_case_pattern"
    ]

    assert len(matching_findings) == 1
    assert matching_findings[0].evidence == "URGENT"


@pytest.mark.asyncio
async def test_detect_rules_extracts_multiple_unique_evidence_matches(
    db_session: AsyncSession,
) -> None:
    db_session.add(
        ThreatPattern(
            name="test_multiple_matches",
            category="phishing",
            pattern=r"\b(urgent|immediately)\b",
            severity="medium",
            score_weight=Decimal("10.00"),
            description="Multiple evidence test.",
            is_active=True,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "URGENT action required. Immediately verify. URGENT.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_multiple_matches"
    ]

    assert len(matching_findings) == 1

    evidence = matching_findings[0].evidence

    assert "URGENT" in evidence
    assert "Immediately" in evidence
    assert evidence.count("|") <= MAX_EVIDENCE_MATCHES - 1


@pytest.mark.asyncio
async def test_detect_rules_deduplicates_pattern_names(
    db_session: AsyncSession,
) -> None:
    db_session.add_all(
        [
            ThreatPattern(
                name="duplicate_pattern",
                category="phishing",
                pattern=r"\bduplicate\b",
                severity="medium",
                score_weight=Decimal("10.00"),
                description="First duplicate.",
                is_active=True,
            ),
            ThreatPattern(
                name="duplicate_pattern",
                category="phishing",
                pattern=r"\bduplicate\b",
                severity="high",
                score_weight=Decimal("30.00"),
                description="Second duplicate.",
                is_active=True,
            ),
        ]
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "This is a duplicate pattern.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "duplicate_pattern"
    ]

    assert len(matching_findings) == 1


@pytest.mark.asyncio
async def test_detect_rules_ignores_non_matching_pattern(
    db_session: AsyncSession,
) -> None:
    db_session.add(
        ThreatPattern(
            name="test_non_matching",
            category="phishing",
            pattern=r"\bdefinitelynotpresent\b",
            severity="medium",
            score_weight=Decimal("10.00"),
            description="Test pattern.",
            is_active=True,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "This message contains nothing suspicious.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_non_matching"
    ]

    assert matching_findings == []


@pytest.mark.asyncio
async def test_detect_rules_ignores_invalid_regex(
    db_session: AsyncSession,
) -> None:
    db_session.add(
        ThreatPattern(
            name="test_invalid_regex",
            category="phishing",
            pattern="[invalid",
            severity="high",
            score_weight=Decimal("20.00"),
            description="Invalid regex test.",
            is_active=True,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "This message contains suspicious content.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_invalid_regex"
    ]

    assert matching_findings == []


@pytest.mark.asyncio
async def test_detect_rules_ignores_empty_pattern(
    db_session: AsyncSession,
) -> None:
    db_session.add(
        ThreatPattern(
            name="test_empty_pattern",
            category="phishing",
            pattern="   ",
            severity="high",
            score_weight=Decimal("20.00"),
            description="Empty pattern test.",
            is_active=True,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "This message contains suspicious content.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_empty_pattern"
    ]

    assert matching_findings == []


@pytest.mark.asyncio
async def test_detect_rules_ignores_oversized_pattern(
    db_session: AsyncSession,
) -> None:
    oversized_pattern = "a" * (MAX_PATTERN_LENGTH + 1)

    db_session.add(
        ThreatPattern(
            name="test_oversized_pattern",
            category="phishing",
            pattern=oversized_pattern,
            severity="high",
            score_weight=Decimal("20.00"),
            description="Oversized pattern test.",
            is_active=True,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "This message contains suspicious content.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_oversized_pattern"
    ]

    assert matching_findings == []


@pytest.mark.asyncio
async def test_detect_rules_ignores_inactive_pattern(
    db_session: AsyncSession,
) -> None:
    db_session.add(
        ThreatPattern(
            name="test_inactive_pattern",
            category="phishing",
            pattern=r"\bsuspicious\b",
            severity="high",
            score_weight=Decimal("20.00"),
            description="Inactive pattern test.",
            is_active=False,
        )
    )

    await db_session.commit()

    findings = await detect_rules(
        db_session,
        "This suspicious message should not match.",
    )

    matching_findings = [
        finding
        for finding in findings
        if finding.pattern_name == "test_inactive_pattern"
    ]

    assert matching_findings == []