import re

import pytest
import pytest_asyncio
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.threat_pattern import ThreatPattern
from app.services.threat_patterns import (
    INITIAL_PATTERNS,
    seed_threat_patterns,
)


EXPECTED_NEW_PATTERNS = {
    "delivery_fee_request",
    "loan_fee_request",
    "tech_support_scam",
    "remote_access_request",
    "crypto_investment",
    "impersonation_claim",
    "fake_support_contact",
}


@pytest_asyncio.fixture
async def clean_db(db_session: AsyncSession) -> AsyncSession:
    # The dev database already holds seeded patterns, which would change
    # the insert counts. Empty the table inside the test transaction;
    # db_session rolls everything back afterwards, so real data is safe.
    await db_session.execute(delete(ThreatPattern))
    await db_session.flush()

    return db_session


@pytest.mark.asyncio
async def test_seed_threat_patterns_inserts_initial_patterns(
    clean_db: AsyncSession,
) -> None:
    inserted = await seed_threat_patterns(clean_db)

    assert inserted == len(INITIAL_PATTERNS)

    result = await clean_db.execute(select(ThreatPattern))

    patterns = result.scalars().all()

    assert len(patterns) == len(INITIAL_PATTERNS)

    names = {pattern.name for pattern in patterns}

    assert EXPECTED_NEW_PATTERNS.issubset(names)


@pytest.mark.asyncio
async def test_seed_threat_patterns_is_idempotent(
    clean_db: AsyncSession,
) -> None:
    first_inserted = await seed_threat_patterns(clean_db)
    second_inserted = await seed_threat_patterns(clean_db)

    assert first_inserted == len(INITIAL_PATTERNS)
    assert second_inserted == 0


@pytest.mark.asyncio
async def test_seeded_patterns_have_valid_detection_metadata(
    clean_db: AsyncSession,
) -> None:
    await seed_threat_patterns(clean_db)

    result = await clean_db.execute(select(ThreatPattern))

    patterns = result.scalars().all()

    assert patterns

    for pattern in patterns:
        assert pattern.name.strip()
        assert pattern.category.strip()
        assert pattern.pattern.strip()
        assert pattern.severity.strip()
        assert pattern.score_weight > 0
        assert pattern.description
        assert pattern.is_active is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "pattern_name,message",
    [
        (
            "delivery_fee_request",
            "Your courier delivery requires an additional payment fee.",
        ),
        (
            "loan_fee_request",
            "Your instant loan requires an upfront fee before approval.",
        ),
        (
            "tech_support_scam",
            "Your computer has a virus, contact support immediately.",
        ),
        (
            "remote_access_request",
            "Install AnyDesk so our technician can access your device.",
        ),
        (
            "crypto_investment",
            "Invest in Bitcoin for guaranteed profit and fixed return.",
        ),
        (
            "impersonation_claim",
            "The bank officer is calling on behalf of the bank.",
        ),
        (
            "fake_support_contact",
            "Contact customer support on WhatsApp for help.",
        ),
    ],
)
async def test_new_patterns_match_expected_threat_language(
    clean_db: AsyncSession,
    pattern_name: str,
    message: str,
) -> None:
    await seed_threat_patterns(clean_db)

    result = await clean_db.execute(
        select(ThreatPattern).where(
            ThreatPattern.name == pattern_name
        )
    )

    pattern = result.scalar_one()

    assert re.search(
        pattern.pattern,
        message,
        flags=re.IGNORECASE,
    )


@pytest.mark.asyncio
async def test_seed_does_not_duplicate_existing_patterns(
    clean_db: AsyncSession,
) -> None:
    existing = INITIAL_PATTERNS[0]

    clean_db.add(ThreatPattern(**existing))
    await clean_db.commit()

    inserted = await seed_threat_patterns(clean_db)

    assert inserted == len(INITIAL_PATTERNS) - 1

    result = await clean_db.execute(
        select(ThreatPattern).where(
            ThreatPattern.name == existing["name"]
        )
    )

    patterns = result.scalars().all()

    assert len(patterns) == 1