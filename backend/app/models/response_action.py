from __future__ import annotations

"""Response action and human approval models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base


class ResponseAction(Base):
    """
    Response action proposed by AI or analyst.
    Requires human approval for consequential containment actions.
    """

    __tablename__ = "response_actions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    action: Mapped[str] = mapped_column(
        String(255), nullable=False
    )  # ISOLATE_HOST, REVOKE_USER_SESSIONS, LOCK_USER_ACCOUNT, BLOCK_IP_ADDRESS, FLAG_ACCOUNT_MONITORING
    why: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    inference: Mapped[str] = mapped_column(Text, default="", nullable=False)
    risk: Mapped[str] = mapped_column(
        String(255), default="LOW", nullable=False
    )  # LOW, MEDIUM, HIGH
    priority: Mapped[int] = mapped_column(
        Integer, default=2, nullable=False
    )  # 1 = Highest, 2 = High, 3 = Medium, 4 = Low
    nist_phase: Mapped[str] = mapped_column(
        String(100), default="CONTAINMENT_ERADICATION_RECOVERY", nullable=False
    )
    attack_technique: Mapped[str | None] = mapped_column(
        String(50), nullable=True
    )  # Associated technique ID if mapped
    source: Mapped[str] = mapped_column(
        String(255), default="AI_ORCHESTRATOR", nullable=False
    )  # AI_ORCHESTRATOR or ANALYST
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)  # 0.0 to 1.0
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(
        String(50), default="PENDING", index=True, nullable=False
    )  # PENDING, APPROVED, REJECTED, SIMULATED_EXECUTED
    safety_disclaimer: Mapped[str] = mapped_column(
        String(255),
        default="SIMULATED ACTION — No production system was modified.",
        nullable=False,
    )
    requested_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    requested_to: Mapped[str | None] = mapped_column(String(100), nullable=True)
    requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident: Mapped["Incident"] = relationship(
        "Incident", back_populates="response_actions", lazy="selectin"
    )
    approvals: Mapped[list["ActionApproval"]] = relationship(
        "ActionApproval",
        back_populates="response_action",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class ActionApproval(Base):
    """Formal audit record of human analyst approval or rejection."""

    __tablename__ = "action_approvals"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    action_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("response_actions.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    decision: Mapped[str] = mapped_column(String(50), nullable=False)  # APPROVED, REJECTED
    approver: Mapped[str] = mapped_column(String(255), nullable=False)  # Analyst user identity
    comment: Mapped[str] = mapped_column(Text, default="", nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    execution_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    response_action: Mapped["ResponseAction"] = relationship(
        "ResponseAction", back_populates="approvals", lazy="selectin"
    )
