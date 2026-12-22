from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.threat_pattern import ThreatPattern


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