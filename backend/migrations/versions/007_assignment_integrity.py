"""Enforce incident assignment integrity and index workspace filters."""

import sqlalchemy as sa
from alembic import op

revision = "007_assignment_integrity"
down_revision = "006_expand_actions"
branch_labels = None
depends_on = None

INDEXED = ("assigned_user_id", "is_archived", "scenario_key")
CONSTRAINT = "fk_incidents_assigned_user_id_users"


def upgrade() -> None:
    conn = op.get_bind()
    # Refuse inconsistent historical data without deleting or rewriting assignments.
    if conn.scalar(
        sa.text(
            "SELECT COUNT(*) FROM incidents i LEFT JOIN users u ON u.id=i.assigned_user_id "
            "WHERE i.assigned_user_id IS NOT NULL AND u.id IS NULL"
        )
    ):
        raise RuntimeError("Unresolved operator assignments. Review the database before migrating.")
    with op.batch_alter_table("incidents") as batch:
        batch.create_foreign_key(
            CONSTRAINT, "users", ["assigned_user_id"], ["id"], ondelete="SET NULL"
        )
        for col in INDEXED:
            batch.create_index(f"ix_incidents_{col}", [col])


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        for col in INDEXED:
            batch.drop_index(f"ix_incidents_{col}")
        batch.drop_constraint(CONSTRAINT, type_="foreignkey")
