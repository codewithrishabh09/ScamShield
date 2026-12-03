from dataclasses import dataclass

from app.detectors.base import DetectionFinding


@dataclass(frozen=True)
class Recommendation:
    summary: str
    actions: list[str]


def build_recommendation(
    findings: list[DetectionFinding],
) -> Recommendation:
    finding_types = {finding.finding_type for finding in findings}

    if findings:
        summary = (
            "This message shows signs of a possible scam. "
            "Review the recommended actions below."
        )
    else:
        summary = "No clear scam indicators were detected."

    actions: list[str] = []

    if {
        "otp_request",
        "credential_request",
    } & finding_types:
        actions.append(
            "Never share OTPs, PINs, passwords, or card details "
            "with anyone."
        )

    if {
        "financial_request",
    } & finding_types:
        actions.append(
            "Do not send money or make payments until the request "
            "is independently verified."
        )

    if {
        "click_link_request",
        "shortener",
        "suspicious_keyword",
    } & finding_types:
        actions.append(
            "Avoid clicking suspicious links."
        )

    if {
        "account_threat",
        "kyc_request",
    } & finding_types:
        actions.append(
            "Verify account or KYC requests through the official "
            "bank, service, or application."
        )

    if {
        "job_offer_bait",
        "guaranteed_investment",
        "reward_bait",
    } & finding_types:
        actions.append(
            "Be cautious of offers promising guaranteed money, "
            "rewards, jobs, or unusually high returns."
        )

    if not actions:
        actions.append(
            "Verify the sender and source before sharing "
            "personal or financial information."
        )

    return Recommendation(
        summary=summary,
        actions=actions,
    )