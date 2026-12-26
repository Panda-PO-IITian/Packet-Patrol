"""001_initial_schema

Revision ID: 001_initial_schema
Revises:
Create Date: 2026-09-28 00:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.base_class import SafeVector

# revision identifiers, used by Alembic.
revision: str = "001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Attempt to enable vector extension if on PostgreSQL
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS \"vector\";")

    # 1. users
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username", sa.String(100), unique=True, index=True, nullable=False),
        sa.Column("email", sa.String(255), unique=True, index=True, nullable=False),
        sa.Column("full_name", sa.String(255), nullable=False),
        sa.Column("role", sa.String(50), nullable=False, default="ANALYST"),
        sa.Column("is_active", sa.Boolean(), nullable=False, default=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 2. incidents
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("title", sa.String(255), index=True, nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("raw_input", sa.Text(), nullable=False),
        sa.Column("incident_type", sa.String(100), nullable=False, default="CREDENTIAL_COMPROMISE"),
        sa.Column("severity", sa.String(50), index=True, nullable=False, default="MEDIUM"),
        sa.Column("status", sa.String(50), index=True, nullable=False, default="INTAKE"),
        sa.Column("challenge_nist_phase", sa.String(100), nullable=False, default="DETECTION_AND_ANALYSIS"),
        sa.Column("awareness_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("owner", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 3. incident_events
    op.create_table(
        "incident_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("sequence_number", sa.Integer(), index=True, nullable=False),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_type", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("current_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 4. findings
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("finding_type", sa.String(50), nullable=False),
        sa.Column("category", sa.String(100), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, default=1.0),
        sa.Column("source_reference", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 5. evidence
    op.create_table(
        "evidence",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("type", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, default=""),
        sa.Column("source", sa.String(255), nullable=False),
        sa.Column("collected_by", sa.String(100), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(64), index=True, nullable=False),
        sa.Column("storage_reference", sa.String(500), nullable=False),
        sa.Column("integrity_status", sa.String(50), nullable=False, default="VERIFIED"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 6. iocs
    op.create_table(
        "iocs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("ioc_type", sa.String(50), nullable=False),
        sa.Column("value", sa.String(255), index=True, nullable=False),
        sa.Column("context", sa.Text(), nullable=False, default=""),
        sa.Column("is_malicious", sa.Boolean(), nullable=False, default=True),
        sa.Column("enrichment", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 7. attack_techniques
    op.create_table(
        "attack_techniques",
        sa.Column("id", sa.String(50), primary_key=True),
        sa.Column("name", sa.String(255), index=True, nullable=False),
        sa.Column("tactic", sa.String(100), index=True, nullable=False),
        sa.Column("description", sa.Text(), nullable=False, default=""),
        sa.Column("url", sa.String(500), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, default=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 8. incident_techniques
    op.create_table(
        "incident_techniques",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("technique_id", sa.String(50), sa.ForeignKey("attack_techniques.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("confidence", sa.String(50), nullable=False, default="CONFIRMED"),
        sa.Column("rationale", sa.Text(), nullable=False, default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 9. response_actions
    op.create_table(
        "response_actions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("why", sa.Text(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False, default=""),
        sa.Column("inference", sa.Text(), nullable=False, default=""),
        sa.Column("risk", sa.String(50), nullable=False, default="LOW"),
        sa.Column("priority", sa.Integer(), nullable=False, default=2),
        sa.Column("nist_phase", sa.String(100), nullable=False, default="CONTAINMENT_ERADICATION_RECOVERY"),
        sa.Column("attack_technique", sa.String(50), nullable=True),
        sa.Column("source", sa.String(50), nullable=False, default="AI_ORCHESTRATOR"),
        sa.Column("confidence", sa.Float(), nullable=False, default=1.0),
        sa.Column("approval_required", sa.Boolean(), nullable=False, default=True),
        sa.Column("status", sa.String(50), index=True, nullable=False, default="PENDING"),
        sa.Column("safety_disclaimer", sa.String(255), nullable=False, default="SIMULATED ACTION — No production system was modified."),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 10. action_approvals
    op.create_table(
        "action_approvals",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("action_id", sa.Uuid(), sa.ForeignKey("response_actions.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("decision", sa.String(50), nullable=False),
        sa.Column("approver", sa.String(255), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False, default=""),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("execution_output", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 11. compliance_assessments
    op.create_table(
        "compliance_assessments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("framework", sa.String(100), nullable=False, default="GDPR_ARTICLE_33"),
        sa.Column("requires_notification", sa.Boolean(), nullable=False, default=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("awareness_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deadline_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("regulatory_authority", sa.String(255), nullable=False, default="Data Protection Authority"),
        sa.Column("status", sa.String(50), nullable=False, default="NOT_APPLICABLE"),
        sa.Column("legal_disclaimer", sa.String(500), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 12. notifications
    op.create_table(
        "notifications",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("recipient", sa.String(255), nullable=False),
        sa.Column("channel", sa.String(50), nullable=False, default="EMAIL"),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(50), nullable=False, default="SENT"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 13. reports
    op.create_table(
        "reports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("report_type", sa.String(50), nullable=False, default="FULL_AUDIT"),
        sa.Column("file_path", sa.String(500), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("generated_by", sa.String(255), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verification_seal", sa.String(50), nullable=False, default="VALID"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 14. audit_logs
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("entity_type", sa.String(100), index=True, nullable=False),
        sa.Column("entity_id", sa.String(255), index=True, nullable=False),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("performed_by", sa.String(255), nullable=False),
        sa.Column("details", sa.Text(), nullable=False, default=""),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 15. ai_runs
    op.create_table(
        "ai_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("capability", sa.String(100), nullable=False),
        sa.Column("provider", sa.String(50), nullable=False),
        sa.Column("model", sa.String(100), nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, default=0),
        sa.Column("completion_tokens", sa.Integer(), nullable=False, default=0),
        sa.Column("input_payload", sa.Text(), nullable=False),
        sa.Column("output_payload", sa.Text(), nullable=False),
        sa.Column("execution_ms", sa.Integer(), nullable=False, default=0),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 16. knowledge_sources
    op.create_table(
        "knowledge_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(100), unique=True, index=True, nullable=False),
        sa.Column("version", sa.String(50), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, default=""),
        sa.Column("source_url", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 17. knowledge_documents
    op.create_table(
        "knowledge_documents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("knowledge_sources.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("title", sa.String(255), index=True, nullable=False),
        sa.Column("section", sa.String(100), index=True, nullable=False),
        sa.Column("document_metadata", sa.Text(), nullable=False, default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 18. knowledge_chunks
    op.create_table(
        "knowledge_chunks",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("document_id", sa.Uuid(), sa.ForeignKey("knowledge_documents.id", ondelete="CASCADE"), index=True, nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("embedding", SafeVector(384), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 19. mock_bank_assets
    op.create_table(
        "mock_bank_assets",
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

    # 20. mock_bank_accounts
    op.create_table(
        "mock_bank_accounts",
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

    # 21. mock_bank_events
    op.create_table(
        "mock_bank_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("asset_id", sa.Uuid(), sa.ForeignKey("mock_bank_assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("mock_bank_accounts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("event_type", sa.String(100), index=True, nullable=False),
        sa.Column("details", sa.Text(), nullable=False, default=""),
        sa.Column("source_ip", sa.String(50), nullable=False, default=""),
        sa.Column("target_resource", sa.String(255), nullable=False, default=""),
        sa.Column("is_suspicious", sa.Boolean(), nullable=False, default=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    # Drop tables in reverse topological order
    op.drop_table("mock_bank_events")
    op.drop_table("mock_bank_accounts")
    op.drop_table("mock_bank_assets")
    op.drop_table("knowledge_chunks")
    op.drop_table("knowledge_documents")
    op.drop_table("knowledge_sources")
    op.drop_table("ai_runs")
    op.drop_table("audit_logs")
    op.drop_table("reports")
    op.drop_table("notifications")
    op.drop_table("compliance_assessments")
    op.drop_table("action_approvals")
    op.drop_table("response_actions")
    op.drop_table("incident_techniques")
    op.drop_table("attack_techniques")
    op.drop_table("iocs")
    op.drop_table("evidence")
    op.drop_table("findings")
    op.drop_table("incident_events")
    op.drop_table("incidents")
    op.drop_table("users")
