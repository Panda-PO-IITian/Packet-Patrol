"""003_production_schema_alignment

Revision ID: 003_production_schema_alignment
Revises: 002_enterprise_hardening
Create Date: 2026-10-07 00:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

# revision identifiers, used by Alembic.
revision: str = "003_production_schema_alignment"
down_revision: str | None = "002_enterprise_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = inspector.get_table_names()

    # 1. Update incidents table with archive reason metadata
    if "incidents" in tables:
        inc_cols = [c["name"] for c in inspector.get_columns("incidents")]
        with op.batch_alter_table("incidents") as batch_op:
            if "archive_reason" not in inc_cols:
                batch_op.add_column(sa.Column("archive_reason", sa.String(100), nullable=True))
            if "archive_reason_detail" not in inc_cols:
                batch_op.add_column(sa.Column("archive_reason_detail", sa.Text(), nullable=True))

    # 2. Update incident_events table with audit fields
    if "incident_events" in tables:
        event_cols = [c["name"] for c in inspector.get_columns("incident_events")]
        with op.batch_alter_table("incident_events") as batch_op:
            if "actor" not in event_cols:
                batch_op.add_column(sa.Column("actor", sa.String(255), nullable=False, server_default="SYSTEM"))
            if "action" not in event_cols:
                batch_op.add_column(sa.Column("action", sa.String(100), nullable=False, server_default=""))
            if "object_id" not in event_cols:
                batch_op.add_column(sa.Column("object_id", sa.String(255), nullable=True))

    # 3. Align mock infrastructure tables from legacy mock_bank naming
    if "mock_bank_assets" in tables and "mock_infrastructure_assets" not in tables:
        op.rename_table("mock_bank_assets", "mock_infrastructure_assets")
    elif "mock_infrastructure_assets" not in tables and "mock_bank_assets" not in tables:
        op.create_table(
            "mock_infrastructure_assets",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("asset_name", sa.String(100), unique=True, index=True, nullable=False),
            sa.Column("asset_type", sa.String(100), nullable=False),
            sa.Column("ip_address", sa.String(50), nullable=False),
            sa.Column("subnet", sa.String(50), nullable=False, default="10.100.4.0/24"),
            sa.Column("status", sa.String(50), index=True, nullable=False, default="ONLINE"),
            sa.Column("risk_level", sa.String(50), nullable=False, default="LOW"),
            sa.Column("metadata_json", sa.Text(), nullable=False, default="{}"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "mock_bank_accounts" in tables and "mock_infrastructure_accounts" not in tables:
        op.rename_table("mock_bank_accounts", "mock_infrastructure_accounts")
    elif "mock_infrastructure_accounts" not in tables and "mock_bank_accounts" not in tables:
        op.create_table(
            "mock_infrastructure_accounts",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("account_number", sa.String(50), unique=True, index=True, nullable=False),
            sa.Column("customer_name", sa.String(255), nullable=False),
            sa.Column("email", sa.String(255), nullable=False),
            sa.Column("balance", sa.Float(), nullable=False, default=0.0),
            sa.Column("currency", sa.String(10), nullable=False, default="EUR"),
            sa.Column("account_status", sa.String(50), index=True, nullable=False, default="ACTIVE"),
            sa.Column("mfa_enabled", sa.Boolean(), nullable=False, default=True),
            sa.Column("failed_login_count", sa.Integer(), nullable=False, default=0),
            sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_login_ip", sa.String(50), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "mock_bank_events" in tables and "mock_infrastructure_events" not in tables:
        op.rename_table("mock_bank_events", "mock_infrastructure_events")
    elif "mock_infrastructure_events" not in tables and "mock_bank_events" not in tables:
        op.create_table(
            "mock_infrastructure_events",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("asset_id", sa.Uuid(), sa.ForeignKey("mock_infrastructure_assets.id", ondelete="SET NULL"), nullable=True),
            sa.Column("account_id", sa.Uuid(), sa.ForeignKey("mock_infrastructure_accounts.id", ondelete="SET NULL"), nullable=True),
            sa.Column("event_type", sa.String(100), index=True, nullable=False),
            sa.Column("details", sa.Text(), nullable=False, default=""),
            sa.Column("source_ip", sa.String(50), nullable=False, default=""),
            sa.Column("target_resource", sa.String(255), nullable=False, default=""),
            sa.Column("is_suspicious", sa.Boolean(), nullable=False, default=False),
            sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    with op.batch_alter_table("incident_events") as batch_op:
        batch_op.drop_column("object_id")
        batch_op.drop_column("action")
        batch_op.drop_column("actor")

    with op.batch_alter_table("incidents") as batch_op:
        batch_op.drop_column("archive_reason_detail")
        batch_op.drop_column("archive_reason")
