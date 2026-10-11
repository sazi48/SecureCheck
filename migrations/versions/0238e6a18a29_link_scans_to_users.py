
"""link scans to users

Revision ID: 0238e6a18a29
Revises: 5b099c0c39a1
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0238e6a18a29"
down_revision: Union[str, Sequence[str], None] = "5b099c0c39a1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column("user_id", sa.Integer(), nullable=True),
    )

    op.create_index(
        "ix_scans_user_id",
        "scans",
        ["user_id"],
        unique=False,
    )

    op.create_foreign_key(
        "fk_scans_user_id_users",
        "scans",
        "users",
        ["user_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint(
        "fk_scans_user_id_users",
        "scans",
        type_="foreignkey",
    )

    op.drop_index(
        "ix_scans_user_id",
        table_name="scans",
    )

    op.drop_column("scans", "user_id")
