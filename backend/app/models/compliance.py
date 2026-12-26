from __future__ import annotations

"""Compliance, notification, and defensible audit report models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base


class ComplianceAssessment(Base):
    """
    Deterministic compliance evaluation record (e.g., GDPR Article 33).
    Tracks regulatory 72-hour notification deadlines strictly derived by the backend.
    """

    __tablename__ = "compliance_assessments"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    framework: Mapped[str] = mapped_column(
        String(100), default="GDPR_ARTICLE_33", nullable=False
    )
    requires_notification: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    awareness_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    deadline_timestamp: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )  # Exactly awareness_timestamp + 72 hours when notification required
    regulatory_authority: Mapped[str] = mapped_column(
        String(255), default="Data Protection Commission (DPC)", nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(50), default="NOT ASSESSED", nullable=False
    )  # NOT ASSESSED, NO TRIGGER IDENTIFIED, POTENTIAL NOTIFICATION, ACTION REQUIRED, DEADLINE APPROACHING, DEADLINE PASSED
    jurisdiction: Mapped[str] = mapped_column(
        String(100), default="EU_GDPR", nullable=False
    )
    organization_role: Mapped[str] = mapped_column(
        String(50), default="CONTROLLER", nullable=False
    )  # CONTROLLER, PROCESSOR
    personal_data_involvement: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    breach_confirmation: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    risk_to_individuals: Mapped[str] = mapped_column(
        String(50), default="LOW", nullable=False
    )  # HIGH, MEDIUM, LOW, UNLIKELY
    required_action: Mapped[str | None] = mapped_column(
        String(500), nullable=True
    )
    review_status: Mapped[str] = mapped_column(
        String(50), default="PENDING_REVIEW", nullable=False
    )  # PENDING_REVIEW, IN_REVIEW, COMPLETED
    notes: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    reviewer: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    legal_disclaimer: Mapped[str] = mapped_column(
        String(500),
        default=(
            "This is an operational compliance aid, not legal advice. "
            "Final legal and regulatory determinations require authorized organizational/legal review."
        ),
        nullable=False,
    )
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
        "Incident", back_populates="compliance_assessments", lazy="selectin")


class Notification(Base):
    """External or internal regulatory communication record."""

    __tablename__ = "notifications"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    recipient: Mapped[str] = mapped_column(String(255), nullable=False)
    channel: Mapped[str] = mapped_column(
        String(50), default="EMAIL", nullable=False
    )  # EMAIL, SIEM_WEBHOOK, SLACK, SMS
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    sent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(50), default="SENT", nullable=False
    )  # QUEUED, SENT, FAILED
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident: Mapped["Incident"] = relationship(
        "Incident", back_populates="notifications", lazy="selectin")


class Report(Base):
    """Defensible incident response report compiled from verified DB records."""

    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_type: Mapped[str] = mapped_column(
        String(50), default="FULL_AUDIT", nullable=False
    )
    report_version: Mapped[str] = mapped_column(
        String(50), default="1.0", nullable=False
    )  # EXECUTIVE_SUMMARY, TECHNICAL_DFIR, REGULATORY_GDPR, FULL_AUDIT
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    generated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    verification_seal: Mapped[str] = mapped_column(
        String(50), default="VALID", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident: Mapped["Incident"] = relationship(
        "Incident", back_populates="reports", lazy="selectin")
