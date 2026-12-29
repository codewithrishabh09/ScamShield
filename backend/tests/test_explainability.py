from decimal import Decimal

from app.detectors.base import DetectionFinding
from app.risk.explainability import build_explanation
from app.risk.models import RiskResult


def make_finding(
    finding_type: str,
    severity: str = "high",
    description: str = "Suspicious activity detected.",
    evidence: str = "suspicious evidence",
    score: str = "20.00",
    category: str = "phishing",
) -> DetectionFinding:
    return DetectionFinding(
        pattern_name=finding_type,
        finding_type=finding_type,
        category=category,
        severity=severity,
        title="Test finding",
        description=description,
        evidence=evidence,
        score_contribution=Decimal(score),
    )


def make_otp_finding() -> DetectionFinding:
    return DetectionFinding(
        pattern_name="otp_request",
        finding_type="otp_request",
        category="otp_scam",
        severity="critical",
        title="OTP request detected",
        description="The message requests an OTP.",
        evidence="Share your OTP now",
        score_contribution=Decimal("25"),
    )


def make_risk(
    score: str,
    risk_level: str,
    category: str = "phishing",
    verdict: str = "suspicious",
    *,
    rule_score: str | None = None,
    extra_score: str = "0",
    signal_count: int = 0,
    strongest_signal: str | None = None,
) -> RiskResult:
    return RiskResult(
        risk_score=Decimal(score),
        risk_level=risk_level,
        category=category,
        verdict=verdict,
        # Default the rule score to the total, so existing tests keep working
        rule_score=Decimal(rule_score if rule_score is not None else score),
        extra_score=Decimal(extra_score),
        signal_count=signal_count,
        strongest_signal=strongest_signal,
    )


# ---- Existing tests ----


def test_critical_scam_explanation():
    risk = make_risk(
        score="85.00",
        risk_level="critical",
        verdict="scam",
    )

    findings = [
        make_finding(
            finding_type="account_threat",
            description="An account suspension threat was detected.",
            evidence="account will be blocked",
        )
    ]

    explanation = build_explanation(risk, findings)

    assert (
        "strong indicators" in explanation.summary.lower()
        or "likely a scam" in explanation.summary.lower()
    )


def test_otp_recommendation():
    risk = make_risk(score="45.00", risk_level="medium")

    findings = [
        make_finding(
            finding_type="otp_request",
            description="An OTP request was detected.",
            evidence="OTP",
        )
    ]

    explanation = build_explanation(risk, findings)

    assert any(
        "otp" in action.lower()
        for action in explanation.recommendation.actions
    )


def test_financial_request_recommendation():
    risk = make_risk(
        score="65.00",
        risk_level="high",
        verdict="high_risk",
    )

    findings = [
        make_finding(
            finding_type="financial_request",
            description="A financial transaction request was detected.",
            evidence="send money",
        )
    ]

    explanation = build_explanation(risk, findings)

    assert any(
        "money" in action.lower() or "payment" in action.lower()
        for action in explanation.recommendation.actions
    )


def test_suspicious_link_recommendation():
    risk = make_risk(score="55.00", risk_level="medium")

    findings = [
        make_finding(
            finding_type="click_link_request",
            description="A suspicious link request was detected.",
            evidence="click this link",
        )
    ]

    explanation = build_explanation(risk, findings)

    assert any(
        "click" in action.lower() or "link" in action.lower()
        for action in explanation.recommendation.actions
    )


def test_safe_content_explanation():
    risk = make_risk(
        score="10.00",
        risk_level="low",
        category="unknown",
        verdict="likely_safe",
    )

    explanation = build_explanation(risk, [])

    assert (
        "no significant scam indicators"
        in explanation.summary.lower()
    )

    assert explanation.reasons

    assert any(
        "verify" in action.lower() or "sender" in action.lower()
        for action in explanation.recommendation.actions
    )


def test_evidence_is_included_in_explanation():
    risk = make_risk(
        score="70.00",
        risk_level="high",
        verdict="high_risk",
    )

    findings = [
        make_finding(
            finding_type="otp_request",
            description="An OTP request was detected.",
            evidence="verify OTP immediately",
        )
    ]

    explanation = build_explanation(risk, findings)

    assert any(
        "verify otp immediately" in reason.lower()
        for reason in explanation.reasons
    )


# ---- New tests ----


def test_explanation_includes_signal_count():
    risk = make_risk(
        score="32.50",
        risk_level="medium",
        category="otp_scam",
        rule_score="32.50",
        signal_count=1,
        strongest_signal="otp_request",
    )

    explanation = build_explanation(risk, [make_otp_finding()])

    assert any(
        "1 detection signal" in reason
        for reason in explanation.reasons
    )


def test_explanation_includes_rule_score():
    risk = make_risk(
        score="32.50",
        risk_level="medium",
        category="otp_scam",
        rule_score="32.50",
        signal_count=1,
        strongest_signal="otp_request",
    )

    explanation = build_explanation(risk, [make_otp_finding()])

    assert any(
        "32.50 risk points" in reason
        for reason in explanation.reasons
    )


def test_explanation_includes_strongest_signal():
    risk = make_risk(
        score="32.50",
        risk_level="medium",
        category="otp_scam",
        rule_score="32.50",
        signal_count=1,
        strongest_signal="otp_request",
    )

    explanation = build_explanation(risk, [make_otp_finding()])

    assert any(
        "otp_request" in reason
        for reason in explanation.reasons
    )


def test_explanation_includes_extra_score():
    risk = make_risk(
        score="15.00",
        risk_level="low",
        category="investment_scam",
        verdict="likely_safe",
        rule_score="0",
        extra_score="15.00",
        signal_count=0,
        strongest_signal=None,
    )

    explanation = build_explanation(risk, [])

    assert any(
        "15.00 risk points" in reason
        for reason in explanation.reasons
    )