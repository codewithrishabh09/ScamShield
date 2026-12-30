"""add user admin flag

Revision ID: 7c741130efbd
Revises: 864161aec6ab
Create Date: 2026-12-30 12:02:50.129971

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "7c741130efbd"
down_revision: Union[str, Sequence[str], None] = "864161aec6ab"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "users",
        sa.Column(
            "is_admin",
            sa.Boolean(),
            server_default="false",
            nullable=False,
        ),
    )

    op.create_index(
        op.f("ix_users_is_admin"),
        "users",
        ["is_admin"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        op.f("ix_users_is_admin"),
        table_name="users",
    )

    op.drop_column(
        "users",
        "is_admin",
    )