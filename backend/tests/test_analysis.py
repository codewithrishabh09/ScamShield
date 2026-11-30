from dataclasses import dataclass
from decimal import Decimal

import pytest

from app.services import analysis
from app.services.analysis import (
    calculate_ml_score,
    is_ml_signal_strong,
    safe_classify,
    serialize_signals,
)
from app.services.ml_classifier import MLClassification


@dataclass
class FakeSignal:
    signal_type: str
    title: str
    score_contribution: Decimal


def test_ml_signal_is_strong_above_threshold() -> None:
    result = MLClassification(category="otp_scam", confidence=0.91)

    assert is_ml_signal_strong(result) is True


def test_ml_signal_is_weak_below_threshold() -> None:
    result = MLClassification(category="otp_scam", confidence=0.50)

    assert is_ml_signal_strong(result) is False


def test_ml_signal_is_weak_when_missing() -> None:
    assert is_ml_signal_strong(None) is False


def test_ml_score_scales_with_confidence() -> None:
    result = MLClassification(category="otp_scam", confidence=0.91)

    assert calculate_ml_score(result) == Decimal("18.20")


def test_ml_score_is_capped_at_max() -> None:
    result = MLClassification(category="otp_scam", confidence=1.0)

    assert calculate_ml_score(result) == Decimal("20.00")


def test_ml_score_is_zero_for_weak_or_missing_result() -> None:
    weak = MLClassification(category="otp_scam", confidence=0.40)

    assert calculate_ml_score(weak) == Decimal("0")
    assert calculate_ml_score(None) == Decimal("0")


def test_serialize_signals_converts_decimal_to_float() -> None:
    signals = [
        FakeSignal(
            signal_type="suspicious_tld",
            title="Suspicious domain extension",
            score_contribution=Decimal("30"),
        )
    ]

    serialized = serialize_signals(signals)

    assert serialized == [
        {
            "signal_type": "suspicious_tld",
            "title": "Suspicious domain extension",
            "score_contribution": 30.0,
        }
    ]


def test_safe_classify_returns_none_when_model_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_missing(text: str):
        raise FileNotFoundError

    monkeypatch.setattr(analysis, "classify_text", raise_missing)

    assert safe_classify("any text") is None


def test_safe_classify_returns_none_on_unexpected_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_error(text: str):
        raise RuntimeError("boom")

    monkeypatch.setattr(analysis, "classify_text", raise_error)

    assert safe_classify("any text") is None