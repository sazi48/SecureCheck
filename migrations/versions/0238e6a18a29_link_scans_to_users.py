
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


def ensure_scans() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("scans"):
        op.create_table(
            "scans",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("domain", sa.String(253), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                      server_default=sa.func.now()),
            sa.Column("result", sa.dialects.postgresql.JSONB(), nullable=False),
        )
        op.create_index("ix_scans_id", "scans", ["id"])
        op.create_index("ix_scans_domain", "scans", ["domain"])
        return

    columns = {column["name"]: column for column in inspector.get_columns("scans")}
    expected = {"id": "INTEGER", "domain": "VARCHAR(253)",
                "created_at": "TIMESTAMP", "result": "JSONB"}
    for name, kind in expected.items():
        column = columns.get(name)
        if not column or str(column["type"]) != kind or column["nullable"]:
            raise RuntimeError(f"Incompatible legacy scans.{name}")
    if not columns["created_at"]["type"].timezone:
        raise RuntimeError("scans.created_at must include a time zone")
    if inspector.get_pk_constraint("scans")["constrained_columns"] != ["id"]:
        raise RuntimeError("Unexpected scans primary key")
    if "user_id" in columns:
        raise RuntimeError("scans.user_id already exists, verify the revision")
    indexes = {index["name"]: index for index in inspector.get_indexes("scans")}
    for name in ("id", "domain"):
        index_name = f"ix_scans_{name}"
        if index_name not in indexes:
            op.create_index(index_name, "scans", [name])
        elif indexes[index_name]["column_names"] != [name] or indexes[index_name]["unique"]:
            raise RuntimeError(f"Unexpected index {index_name}")


def upgrade() -> None:
    ensure_scans()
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
