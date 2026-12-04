"""Ensure each user has one feedback record per scan.

Revision ID: 9f20b1a4c8d3
Revises: 864161aec6ab
Create Date: 2026-12-04
"""

from typing import Sequence, Union

from alembic import op


revision: str = "9f20b1a4c8d3"
down_revision: Union[str, Sequence[str], None] = "864161aec6ab"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Keep the oldest feedback if earlier concurrent requests created duplicates.
    op.execute(
        """
        DELETE FROM user_feedback AS duplicate
        USING user_feedback AS retained
        WHERE duplicate.scan_id = retained.scan_id
          AND duplicate.user_id = retained.user_id
          AND (
              duplicate.created_at > retained.created_at
              OR (
                  duplicate.created_at = retained.created_at
                  AND duplicate.id > retained.id
              )
          )
        """
    )
    op.create_unique_constraint(
        "uq_user_feedback_scan_user",
        "user_feedback",
        ["scan_id", "user_id"],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_user_feedback_scan_user",
        "user_feedback",
        type_="unique",
    )
