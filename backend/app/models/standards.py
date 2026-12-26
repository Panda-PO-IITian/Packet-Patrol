from __future__ import annotations

"""Standards models: MITRE ATT&CK techniques and incident mappings."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base


class AttackTechnique(Base):
    """Local MITRE Enterprise ATT&CK technique reference."""

    __tablename__ = "attack_techniques"

    id: Mapped[str] = mapped_column(String(50), primary_key=True)  # e.g. T1078, T1078.004, T1530
    name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    tactic: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident_mappings: Mapped[list["IncidentTechnique"]] = relationship(
        "IncidentTechnique", back_populates="technique", lazy="selectin"
    )


class IncidentTechnique(Base):
    """Mapping of a verified ATT&CK technique to an incident with rationale."""

    __tablename__ = "incident_techniques"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    technique_id: Mapped[str] = mapped_column(
        String(50),
        ForeignKey("attack_techniques.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    confidence: Mapped[str] = mapped_column(
        String(50), default="CONFIRMED", nullable=False
    )  # CONFIRMED, SUSPECTED, INSUFFICIENT_EVIDENCE
    rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident: Mapped["Incident"] = relationship(
        "Incident", back_populates="incident_techniques", lazy="selectin"
    )
    technique: Mapped["AttackTechnique"] = relationship(
        "AttackTechnique", back_populates="incident_mappings", lazy="selectin"
    )
