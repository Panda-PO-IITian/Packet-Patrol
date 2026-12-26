"""006_expand_actions

Revision ID: 006_expand_actions
Revises: 005_report_version_alignment
Create Date: 2026-10-07 00:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

# revision identifiers, used by Alembic.
revision: str = "006_expand_actions"
down_revision: str | None = "005_report_version_alignment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = inspector.get_table_names()

    if "response_actions" in tables:
        with op.batch_alter_table("response_actions") as batch_op:
            batch_op.alter_column("risk", type_=sa.String(255), existing_type=sa.String(50), existing_nullable=False)
            batch_op.alter_column("action", type_=sa.String(255), existing_type=sa.String(100), existing_nullable=False)
            batch_op.alter_column("source", type_=sa.String(255), existing_type=sa.String(50), existing_nullable=False)


def downgrade() -> None:
    with op.batch_alter_table("response_actions") as batch_op:
        batch_op.alter_column("source", type_=sa.String(50), existing_type=sa.String(255), existing_nullable=False)
        batch_op.alter_column("action", type_=sa.String(100), existing_type=sa.String(255), existing_nullable=False)
        batch_op.alter_column("risk", type_=sa.String(50), existing_type=sa.String(255), existing_nullable=False)
