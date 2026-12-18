import pytest
from pydantic import ValidationError

from app.schemas.scan import (
    MAX_SCAN_CONTENT_LENGTH,
    MIN_SCAN_CONTENT_LENGTH,
    ScanCreate,
)


def test_scan_create_strips_input_type_and_content():
    payload = ScanCreate(
        input_type="  message  ",
        content="  suspicious message  ",
    )

    assert payload.input_type == "message"
    assert payload.content == "suspicious message"


def test_scan_create_accepts_minimum_content_length():
    payload = ScanCreate(
        input_type="message",
        content="a",
    )

    assert len(payload.content) == MIN_SCAN_CONTENT_LENGTH


def test_scan_create_accepts_maximum_content_length():
    payload = ScanCreate(
        input_type="message",
        content="a" * MAX_SCAN_CONTENT_LENGTH,
    )

    assert len(payload.content) == MAX_SCAN_CONTENT_LENGTH


def test_scan_create_rejects_empty_content():
    with pytest.raises(ValidationError):
        ScanCreate(
            input_type="message",
            content="",
        )


def test_scan_create_rejects_whitespace_only_content():
    with pytest.raises(ValidationError):
        ScanCreate(
            input_type="message",
            content="     ",
        )


def test_scan_create_rejects_content_above_maximum_length():
    with pytest.raises(ValidationError):
        ScanCreate(
            input_type="message",
            content="a" * (MAX_SCAN_CONTENT_LENGTH + 1),
        )


def test_scan_create_rejects_empty_input_type():
    with pytest.raises(ValidationError):
        ScanCreate(
            input_type="",
            content="hello",
        )


def test_scan_create_rejects_whitespace_only_input_type():
    with pytest.raises(ValidationError):
        ScanCreate(
            input_type="     ",
            content="hello",
        )


def test_scan_create_rejects_unknown_extra_fields():
    with pytest.raises(ValidationError):
        ScanCreate(
            input_type="message",
            content="hello",
            unexpected_field="should be rejected",
        )


def test_scan_create_preserves_supported_input_types():
    message_payload = ScanCreate(
        input_type="message",
        content="hello",
    )

    url_payload = ScanCreate(
        input_type="url",
        content="https://example.com",
    )

    assert message_payload.input_type == "message"
    assert url_payload.input_type == "url"