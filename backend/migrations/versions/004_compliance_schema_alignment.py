"""004_compliance_schema_alignment

Revision ID: 004_compliance_schema_alignment
Revises: 003_production_schema_alignment
Create Date: 2026-10-07 00:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

# revision identifiers, used by Alembic.
revision: str = "004_compliance_schema_alignment"
down_revision: str | None = "003_production_schema_alignment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = inspector.get_table_names()

    if "compliance_assessments" in tables:
        comp_cols = [c["name"] for c in inspector.get_columns("compliance_assessments")]
        with op.batch_alter_table("compliance_assessments") as batch_op:
            if "jurisdiction" not in comp_cols:
                batch_op.add_column(sa.Column("jurisdiction", sa.String(100), nullable=False, server_default="EU_GDPR"))
            if "organization_role" not in comp_cols:
                batch_op.add_column(sa.Column("organization_role", sa.String(50), nullable=False, server_default="CONTROLLER"))
            if "personal_data_involvement" not in comp_cols:
                batch_op.add_column(sa.Column("personal_data_involvement", sa.Boolean(), nullable=False, server_default=sa.false()))
            if "breach_confirmation" not in comp_cols:
                batch_op.add_column(sa.Column("breach_confirmation", sa.Boolean(), nullable=False, server_default=sa.false()))
            if "risk_to_individuals" not in comp_cols:
                batch_op.add_column(sa.Column("risk_to_individuals", sa.String(50), nullable=False, server_default="LOW"))
            if "required_action" not in comp_cols:
                batch_op.add_column(sa.Column("required_action", sa.String(500), nullable=True))
            if "review_status" not in comp_cols:
                batch_op.add_column(sa.Column("review_status", sa.String(50), nullable=False, server_default="PENDING_REVIEW"))
            if "notes" not in comp_cols:
                batch_op.add_column(sa.Column("notes", sa.Text(), nullable=True))
            if "reviewer" not in comp_cols:
                batch_op.add_column(sa.Column("reviewer", sa.String(100), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("compliance_assessments") as batch_op:
        batch_op.drop_column("reviewer")
        batch_op.drop_column("notes")
        batch_op.drop_column("review_status")
        batch_op.drop_column("required_action")
        batch_op.drop_column("risk_to_individuals")
        batch_op.drop_column("breach_confirmation")
        batch_op.drop_column("personal_data_involvement")
        batch_op.drop_column("organization_role")
        batch_op.drop_column("jurisdiction")
