from datetime import datetime, timezone

import pytest

from app.models.scan import Scan
from app.services.scan_lifecycle import (
    SCAN_STATUS_COMPLETED,
    SCAN_STATUS_FAILED,
    SCAN_STATUS_PENDING,
    ScanLifecycleError,
    transition_scan,
    validate_scan_state,
)


def build_scan(
    *,
    status: str = SCAN_STATUS_PENDING,
    completed_at=None,
) -> Scan:
    return Scan(
        status=status,
        completed_at=completed_at,
    )


def test_pending_scan_has_no_completion_timestamp():
    scan = build_scan()

    validate_scan_state(scan)

    assert scan.status == SCAN_STATUS_PENDING
    assert scan.completed_at is None


def test_pending_to_completed_is_allowed():
    scan = build_scan()

    completed_at = datetime.now(timezone.utc)

    transition_scan(
        scan,
        target_status=SCAN_STATUS_COMPLETED,
        completed_at=completed_at,
    )

    assert scan.status == SCAN_STATUS_COMPLETED
    assert scan.completed_at == completed_at

    validate_scan_state(scan)


def test_pending_to_failed_is_allowed():
    scan = build_scan()

    failed_at = datetime.now(timezone.utc)

    transition_scan(
        scan,
        target_status=SCAN_STATUS_FAILED,
        completed_at=failed_at,
    )

    assert scan.status == SCAN_STATUS_FAILED
    assert scan.completed_at == failed_at

    validate_scan_state(scan)


@pytest.mark.parametrize(
    "current_status,target_status",
    [
        (SCAN_STATUS_COMPLETED, SCAN_STATUS_PENDING),
        (SCAN_STATUS_COMPLETED, SCAN_STATUS_FAILED),
        (SCAN_STATUS_FAILED, SCAN_STATUS_PENDING),
        (SCAN_STATUS_FAILED, SCAN_STATUS_COMPLETED),
        (SCAN_STATUS_PENDING, SCAN_STATUS_PENDING),
    ],
)
def test_invalid_scan_transitions_are_rejected(
    current_status,
    target_status,
):
    scan = build_scan(
        status=current_status,
        completed_at=(
            datetime.now(timezone.utc)
            if current_status
            in {
                SCAN_STATUS_COMPLETED,
                SCAN_STATUS_FAILED,
            }
            else None
        ),
    )

    with pytest.raises(ScanLifecycleError):
        transition_scan(
            scan,
            target_status=target_status,
        )


def test_invalid_current_status_is_rejected():
    scan = build_scan(
        status="processing",
    )

    with pytest.raises(ScanLifecycleError):
        validate_scan_state(scan)


def test_invalid_target_status_is_rejected():
    scan = build_scan()

    with pytest.raises(ScanLifecycleError):
        transition_scan(
            scan,
            target_status="processing",
        )


def test_pending_scan_cannot_have_completed_at():
    scan = build_scan(
        completed_at=datetime.now(timezone.utc),
    )

    with pytest.raises(ScanLifecycleError):
        validate_scan_state(scan)


@pytest.mark.parametrize(
    "status",
    [
        SCAN_STATUS_COMPLETED,
        SCAN_STATUS_FAILED,
    ],
)
def test_terminal_scan_requires_completed_at(status):
    scan = build_scan(
        status=status,
        completed_at=None,
    )

    with pytest.raises(ScanLifecycleError):
        validate_scan_state(scan)


def test_completed_at_must_be_timezone_aware():
    scan = build_scan()

    naive_datetime = datetime.now()

    with pytest.raises(ScanLifecycleError):
        transition_scan(
            scan,
            target_status=SCAN_STATUS_COMPLETED,
            completed_at=naive_datetime,
        )


def test_transition_generates_timestamp_when_not_provided():
    scan = build_scan()

    transition_scan(
        scan,
        target_status=SCAN_STATUS_COMPLETED,
    )

    assert scan.status == SCAN_STATUS_COMPLETED
    assert scan.completed_at is not None
    assert scan.completed_at.tzinfo is not None


def test_failed_transition_generates_timestamp_when_not_provided():
    scan = build_scan()

    transition_scan(
        scan,
        target_status=SCAN_STATUS_FAILED,
    )

    assert scan.status == SCAN_STATUS_FAILED
    assert scan.completed_at is not None
    assert scan.completed_at.tzinfo is not None