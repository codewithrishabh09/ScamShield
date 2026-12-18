from datetime import datetime, timezone

from app.models.scan import Scan


SCAN_STATUS_PENDING = "pending"
SCAN_STATUS_COMPLETED = "completed"
SCAN_STATUS_FAILED = "failed"

VALID_SCAN_STATUSES = {
    SCAN_STATUS_PENDING,
    SCAN_STATUS_COMPLETED,
    SCAN_STATUS_FAILED,
}

ALLOWED_SCAN_TRANSITIONS = {
    SCAN_STATUS_PENDING: {
        SCAN_STATUS_COMPLETED,
        SCAN_STATUS_FAILED,
    },
    SCAN_STATUS_COMPLETED: set(),
    SCAN_STATUS_FAILED: set(),
}


class ScanLifecycleError(ValueError):
    """Raised when a scan violates its lifecycle rules."""


def transition_scan(
    scan: Scan,
    *,
    target_status: str,
    completed_at: datetime | None = None,
) -> Scan:
    """
    Apply a valid scan lifecycle transition.

    Valid transitions:
        pending -> completed
        pending -> failed

    Terminal states:
        completed
        failed
    """
    if scan.status not in VALID_SCAN_STATUSES:
        raise ScanLifecycleError(
            f"Scan has invalid current status: {scan.status!r}."
        )

    if target_status not in VALID_SCAN_STATUSES:
        raise ScanLifecycleError(
            f"Scan has invalid target status: {target_status!r}."
        )

    if target_status not in ALLOWED_SCAN_TRANSITIONS[scan.status]:
        raise ScanLifecycleError(
            f"Invalid scan status transition: "
            f"{scan.status!r} -> {target_status!r}."
        )

    if target_status == SCAN_STATUS_PENDING:
        if completed_at is not None:
            raise ScanLifecycleError(
                "A pending scan cannot have completed_at."
            )

        scan.status = SCAN_STATUS_PENDING
        scan.completed_at = None
        return scan

    if completed_at is None:
        completed_at = datetime.now(timezone.utc)

    if completed_at.tzinfo is None:
        raise ScanLifecycleError(
            "completed_at must be timezone-aware."
        )

    scan.status = target_status
    scan.completed_at = completed_at

    return scan


def validate_scan_state(scan: Scan) -> None:
    """
    Validate the persisted lifecycle state of a scan.

    This function does not modify the scan.
    """
    if scan.status not in VALID_SCAN_STATUSES:
        raise ScanLifecycleError(
            f"Scan has invalid status: {scan.status!r}."
        )

    if scan.status == SCAN_STATUS_PENDING:
        if scan.completed_at is not None:
            raise ScanLifecycleError(
                "A pending scan cannot have completed_at."
            )
        return

    if scan.completed_at is None:
        raise ScanLifecycleError(
            f"A {scan.status} scan must have completed_at."
        )