"""005_report_version_alignment

Revision ID: 005_report_version_alignment
Revises: 004_compliance_schema_alignment
Create Date: 2026-10-07 00:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

# revision identifiers, used by Alembic.
revision: str = "005_report_version_alignment"
down_revision: str | None = "004_compliance_schema_alignment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = inspector.get_table_names()

    if "reports" in tables:
        rep_cols = [c["name"] for c in inspector.get_columns("reports")]
        with op.batch_alter_table("reports") as batch_op:
            if "report_version" not in rep_cols:
                batch_op.add_column(sa.Column("report_version", sa.String(50), nullable=False, server_default="1.0"))


def downgrade() -> None:
    with op.batch_alter_table("reports") as batch_op:
        batch_op.drop_column("report_version")
