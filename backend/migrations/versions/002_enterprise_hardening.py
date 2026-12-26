"""002_enterprise_hardening

Revision ID: 002_enterprise_hardening
Revises: 001_initial_schema
Create Date: 2026-10-06 00:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

# revision identifiers, used by Alembic.
revision: str = "002_enterprise_hardening"
down_revision: str | None = "001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = inspector.get_table_names()

    # 1. Ensure user_sessions table exists
    if "user_sessions" not in tables:
        op.create_table(
            "user_sessions",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False),
            sa.Column("token", sa.String(255), unique=True, index=True, nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        )

    # 2. Update users table with password fields if missing
    if "users" in tables:
        user_cols = [c["name"] for c in inspector.get_columns("users")]
        with op.batch_alter_table("users") as batch_op:
            if "password_hash" not in user_cols:
                batch_op.add_column(sa.Column("password_hash", sa.String(255), nullable=False, server_default=""))
            if "must_change_password" not in user_cols:
                batch_op.add_column(sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.false()))

    # 3. Update response_actions table with approval request fields if missing
    if "response_actions" in tables:
        resp_cols = [c["name"] for c in inspector.get_columns("response_actions")]
        with op.batch_alter_table("response_actions") as batch_op:
            if "requested_by" not in resp_cols:
                batch_op.add_column(sa.Column("requested_by", sa.String(100), nullable=True))
            if "requested_to" not in resp_cols:
                batch_op.add_column(sa.Column("requested_to", sa.String(100), nullable=True))
            if "requested_at" not in resp_cols:
                batch_op.add_column(sa.Column("requested_at", sa.DateTime(timezone=True), nullable=True))

    # 4. Update incidents table with enterprise hardening & severity assessment fields
    if "incidents" in tables:
        inc_cols = [c["name"] for c in inspector.get_columns("incidents")]
        with op.batch_alter_table("incidents") as batch_op:
            if "assigned_user_id" not in inc_cols:
                batch_op.add_column(sa.Column("assigned_user_id", sa.Uuid(), nullable=True))
            if "scenario_key" not in inc_cols:
                batch_op.add_column(sa.Column("scenario_key", sa.String(100), nullable=True))
            if "is_archived" not in inc_cols:
                batch_op.add_column(sa.Column("is_archived", sa.Boolean(), nullable=False, server_default=sa.false()))
            if "archived_at" not in inc_cols:
                batch_op.add_column(sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True))
            if "archived_by" not in inc_cols:
                batch_op.add_column(sa.Column("archived_by", sa.String(100), nullable=True))
            if "severity_score" not in inc_cols:
                batch_op.add_column(sa.Column("severity_score", sa.Float(), nullable=True))
            if "severity_confidence" not in inc_cols:
                batch_op.add_column(sa.Column("severity_confidence", sa.String(50), nullable=True))
            if "severity_factors" not in inc_cols:
                batch_op.add_column(sa.Column("severity_factors", sa.Text(), nullable=True))
            if "severity_rationale" not in inc_cols:
                batch_op.add_column(sa.Column("severity_rationale", sa.Text(), nullable=True))
            if "severity_assessed_at" not in inc_cols:
                batch_op.add_column(sa.Column("severity_assessed_at", sa.DateTime(timezone=True), nullable=True))
            if "severity_assessment_version" not in inc_cols:
                batch_op.add_column(sa.Column("severity_assessment_version", sa.String(50), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch_op:
        batch_op.drop_column("severity_assessment_version")
        batch_op.drop_column("severity_assessed_at")
        batch_op.drop_column("severity_rationale")
        batch_op.drop_column("severity_factors")
        batch_op.drop_column("severity_confidence")
        batch_op.drop_column("severity_score")
        batch_op.drop_column("archived_by")
        batch_op.drop_column("archived_at")
        batch_op.drop_column("is_archived")
        batch_op.drop_column("scenario_key")
        batch_op.drop_column("assigned_user_id")

    with op.batch_alter_table("response_actions") as batch_op:
        batch_op.drop_column("requested_at")
        batch_op.drop_column("requested_to")
        batch_op.drop_column("requested_by")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("must_change_password")
        batch_op.drop_column("password_hash")

    op.drop_table("user_sessions")
