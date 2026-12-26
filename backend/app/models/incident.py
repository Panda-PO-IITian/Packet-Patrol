from __future__ import annotations

"""Incident and Incident Event models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base


class Incident(Base):
    """Core incident model maintaining official lifecycle and compliance timestamps."""

    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    raw_input: Mapped[str] = mapped_column(Text, nullable=False)
    incident_type: Mapped[str] = mapped_column(
        String(100), default="CREDENTIAL_COMPROMISE", nullable=False
    )
    severity: Mapped[str] = mapped_column(
        String(50), default="MEDIUM", index=True, nullable=False
    )  # LOW, MEDIUM, HIGH, CRITICAL
    status: Mapped[str] = mapped_column(
        String(50), default="NEW", index=True, nullable=False
    )  # INTAKE, TRIAGED, INVESTIGATING, CONTAINED, CLOSED
    challenge_nist_phase: Mapped[str] = mapped_column(
        String(100), default="DETECTION_AND_ANALYSIS", nullable=False
    )  # 4 Challenge phases
    awareness_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    owner: Mapped[str | None] = mapped_column(String(100), nullable=True)
    assigned_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    is_archived: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False, index=True
    )
    archived_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    archived_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    archive_reason: Mapped[str | None] = mapped_column(String(100), nullable=True)
    archive_reason_detail: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Automated severity engine fields
    severity_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity_confidence: Mapped[str | None] = mapped_column(String(50), nullable=True)
    severity_factors: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity_assessed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    severity_assessment_version: Mapped[str | None] = mapped_column(String(50), nullable=True)

    scenario_key: Mapped[str | None] = mapped_column(String(100), index=True, nullable=True)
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

    assigned_user: Mapped["User | None"] = relationship("User", foreign_keys=[assigned_user_id], lazy="selectin")

    # Relationships
    events: Mapped[list["IncidentEvent"]] = relationship(
        "IncidentEvent",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEvent.sequence_number",
        lazy="selectin",
    )
    findings: Mapped[list["Finding"]] = relationship(
        "Finding", back_populates="incident", cascade="all, delete-orphan", lazy="selectin"
    )
    evidence: Mapped[list["Evidence"]] = relationship(
        "Evidence", back_populates="incident", cascade="all, delete-orphan", lazy="selectin"
    )
    iocs: Mapped[list["IOC"]] = relationship(
        "IOC", back_populates="incident", cascade="all, delete-orphan", lazy="selectin"
    )
    incident_techniques: Mapped[list["IncidentTechnique"]] = relationship(
        "IncidentTechnique",
        back_populates="incident",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    response_actions: Mapped[list["ResponseAction"]] = relationship(
        "ResponseAction", back_populates="incident", cascade="all, delete-orphan", lazy="selectin"
    )
    compliance_assessments: Mapped[list["ComplianceAssessment"]] = relationship(
        "ComplianceAssessment",
        back_populates="incident",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    notifications: Mapped[list["Notification"]] = relationship(
        "Notification", back_populates="incident", cascade="all, delete-orphan", lazy="selectin"
    )
    reports: Mapped[list["Report"]] = relationship(
        "Report", back_populates="incident", cascade="all, delete-orphan", lazy="selectin"
    )
    ai_runs: Mapped[list["AIRun"]] = relationship(
        "AIRun", back_populates="incident", cascade="all, delete-orphan", lazy="selectin"
    )


class IncidentEvent(Base):
    """Tamper-evident timeline event with cryptographic SHA-256 chain."""

    __tablename__ = "incident_events"
    __table_args__ = (
        UniqueConstraint("incident_id", "sequence_number", name="uq_incident_events_sequence"),
        UniqueConstraint("incident_id", "previous_hash", name="uq_incident_events_previous_hash"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    sequence_number: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    actor: Mapped[str] = mapped_column(String(255), default="SYSTEM", nullable=False)
    event_type: Mapped[str] = mapped_column(
        String(100), nullable=False
    )  # INTAKE, TRIAGE, INVESTIGATION, EVIDENCE, RECOMMENDATIONS, APPROVALS, REJECTIONS, MOCK_ACTIONS, COMPLIANCE, REPORT, VERIFICATION
    action: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    object_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)  # Deterministic JSON
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    current_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident: Mapped["Incident"] = relationship(
        "Incident", back_populates="events", lazy="selectin"
    )
