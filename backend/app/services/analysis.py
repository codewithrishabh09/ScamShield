import logging
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.detectors.rule_detector import detect_rules
from app.db.transaction import commit_with_rollback
from app.models.analysis_result import AnalysisResult
from app.models.risk_finding import RiskFinding
from app.models.scan import Scan
from app.models.url_analysis import URLAnalysis
from app.risk.engine import calculate_risk
from app.risk.explainability import Explanation as RiskExplanation
from app.risk.explainability import build_explanation
from app.risk.scoring import deduplicate_findings
from app.services.explanation import Explanation, build_explanations
from app.services.ml_classifier import MLClassification, classify_text
from app.services.scan_lifecycle import (
    SCAN_STATUS_COMPLETED,
    transition_scan,
)
from app.services.url_analyzer import analyze_content_urls

logger = logging.getLogger(__name__)

ML_CONFIDENCE_THRESHOLD = 0.70
ML_MAX_SCORE = Decimal("20")
ML_MODEL_NAME = "tfidf-logistic-regression-v1"
ML_EVIDENCE_MAX_CHARS = 500


@dataclass
class ScanAnalysisOutput:
    analysis_result: AnalysisResult
    risk_summary: str
    recommendation: Any
    explanations: list[Explanation]
    explanation: RiskExplanation


def serialize_signals(signals) -> list[dict]:
    serialized = []

    for signal in signals:
        if is_dataclass(signal):
            data = asdict(signal)
        elif hasattr(signal, "model_dump"):
            data = signal.model_dump()
        else:
            data = dict(vars(signal))

        for key, value in data.items():
            if isinstance(value, Decimal):
                data[key] = float(value)

        serialized.append(data)

    return serialized


def safe_classify(text: str) -> MLClassification | None:
    try:
        return classify_text(text)
    except FileNotFoundError:
        logger.warning("ML model not found, skipping ML signal.")
    except Exception:
        logger.exception(
            "ML classification failed, skipping ML signal."
        )

    return None


def is_ml_signal_strong(
    ml_result: MLClassification | None,
) -> bool:
    return (
        ml_result is not None
        and ml_result.confidence >= ML_CONFIDENCE_THRESHOLD
    )


def calculate_ml_score(
    ml_result: MLClassification | None,
) -> Decimal:
    if not is_ml_signal_strong(ml_result):
        return Decimal("0")

    score = min(
        Decimal(str(ml_result.confidence)) * ML_MAX_SCORE,
        ML_MAX_SCORE,
    )

    return score.quantize(
        Decimal("0.01"),
        rounding=ROUND_HALF_UP,
    )


async def analyze_scan(
    db: AsyncSession,
    scan: Scan,
) -> ScanAnalysisOutput:
    scan_id = scan.id
    scan_content = scan.content

    rule_matches = await detect_rules(
        db,
        scan_content,
    )

    url_results = analyze_content_urls(
        scan_content,
    )

    ml_result = safe_classify(
        scan_content,
    )

    ml_strong = is_ml_signal_strong(
        ml_result,
    )

    ml_score = calculate_ml_score(
        ml_result,
    )

    all_findings = list(rule_matches)

    for result in url_results:
        all_findings.extend(
            result.signals
        )

    unique_findings = deduplicate_findings(
        all_findings
    )

    risk_result = calculate_risk(
        unique_findings,
        extra_score=ml_score,
        extra_category=(
            ml_result.category
            if ml_strong
            else None
        ),
    )

    explanation = build_explanation(
        risk_result,
        unique_findings,
    )

    explanations = build_explanations(
        all_findings
    )

    if ml_strong:
        explanations.append(
            Explanation(
                finding_type="ml_classification",
                title=(
                    f"ML model detected "
                    f"{ml_result.category}"
                ),
                description=(
                    "The NLP classifier identified "
                    "language patterns associated "
                    "with this scam category."
                ),
                evidence=None,
                severity="medium",
                score_contribution=ml_score,
            )
        )

    analysis_result = AnalysisResult(
        scan_id=scan_id,
        risk_score=risk_result.risk_score,
        risk_level=risk_result.risk_level,
        category=risk_result.category,
        verdict=risk_result.verdict,
        recommendation=(
            explanation.recommendation.summary
        ),
        model_version=(
            "rules-v1+url-v1+ml-tfidf-lr-v1"
            if ml_strong
            else "rules-v1+url-v1"
        ),
    )

    db.add(analysis_result)

    await db.flush()

    for match in rule_matches:
        db.add(
            RiskFinding(
                analysis_id=analysis_result.id,
                finding_type=match.finding_type,
                severity=match.severity,
                title=match.title,
                description=match.description,
                evidence=match.evidence,
                score_contribution=match.score_contribution,
            )
        )

    if ml_strong:
        db.add(
            RiskFinding(
                analysis_id=analysis_result.id,
                finding_type="ml_classification",
                severity="medium",
                title=(
                    f"ML model detected "
                    f"{ml_result.category}"
                ),
                description=(
                    "The NLP classifier identified "
                    "language patterns associated "
                    "with this scam category."
                ),
                evidence=scan_content[
                    :ML_EVIDENCE_MAX_CHARS
                ],
                score_contribution=ml_score,
                extra_metadata={
                    "model": ML_MODEL_NAME,
                    "confidence": ml_result.confidence,
                    "category": ml_result.category,
                },
            )
        )

    for result in url_results:
        db.add(
            URLAnalysis(
                scan_id=scan_id,
                url=result.url,
                domain=result.domain,
                is_https=result.is_https,
                is_suspicious=result.is_suspicious,
                risk_score=result.risk_score,
                signals=serialize_signals(
                    result.signals
                ),
            )
        )

    transition_scan(
        scan,
        target_status=SCAN_STATUS_COMPLETED,
        completed_at=datetime.now(timezone.utc),
    )

    await commit_with_rollback(db)

    await db.refresh(
        analysis_result
    )

    return ScanAnalysisOutput(
        analysis_result=analysis_result,
        risk_summary=explanation.summary,
        recommendation=explanation.recommendation,
        explanations=explanations,
        explanation=explanation,
    )