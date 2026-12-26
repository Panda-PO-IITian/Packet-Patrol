from __future__ import annotations

"""Investigation models: Findings, Evidence, and Indicators of Compromise (IOCs)."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base


class Finding(Base):
    """Categorized finding strictly separated into Evidence, Inference, or Recommendation."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    finding_type: Mapped[str] = mapped_column(
        String(50), nullable=False
    )  # EVIDENCE, INFERENCE, RECOMMENDATION
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    source_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident: Mapped["Incident"] = relationship(
        "Incident", back_populates="findings", lazy="selectin"
    )


class Evidence(Base):
    """Uploaded forensic artifact with cryptographic SHA-256 integrity validation."""

    __tablename__ = "evidence"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[str] = mapped_column(
        String(100), nullable=False
    )  # LOG_FILE, PCAP, MEMORY_DUMP, SIEM_EXPORT, CONFIG
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source: Mapped[str] = mapped_column(
        String(255), nullable=False
    )  # e.g. Core Enterprise Server, Edge Firewall
    collected_by: Mapped[str] = mapped_column(String(100), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)  # in bytes
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    storage_reference: Mapped[str] = mapped_column(String(500), nullable=False)  # storage path
    integrity_status: Mapped[str] = mapped_column(
        String(50), default="VERIFIED", nullable=False
    )  # VERIFIED, UNVERIFIED, INTEGRITY_CHECK_FAILED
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
        "Incident", back_populates="evidence", lazy="selectin"
    )


class IOC(Base):
    """Extracted Indicator of Compromise associated with an incident."""

    __tablename__ = "iocs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    ioc_type: Mapped[str] = mapped_column(
        String(50), nullable=False
    )  # IP, DOMAIN, URL, HASH_SHA256, USER_ACCOUNT
    value: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    context: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    enrichment: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON metadata
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    incident: Mapped["Incident"] = relationship("Incident", back_populates="iocs", lazy="selectin")
