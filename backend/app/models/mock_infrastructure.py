from __future__ import annotations
from typing import Optional

"""Synthetic Mock Infrastructure models simulating general enterprise assets, accounts, and events."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base


class MockInfrastructureAsset(Base):
    """
    Synthetic enterprise infrastructure asset (Database, Auth Server, API Gateway, Application Server, Workstation).
    Target for simulated response actions.
    """

    __tablename__ = "mock_infrastructure_assets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    asset_name: Mapped[str] = mapped_column(String(100), unique=True, index=True, nullable=False)
    asset_type: Mapped[str] = mapped_column(
        String(100), nullable=False
    )  # DATABASE, AUTH_SERVER, API_GATEWAY, APPLICATION_SERVER, WORKSTATION
    ip_address: Mapped[str] = mapped_column(String(50), nullable=False)
    subnet: Mapped[str] = mapped_column(String(50), default="10.100.4.0/24", nullable=False)
    status: Mapped[str] = mapped_column(
        String(50), default="ONLINE", index=True, nullable=False
    )  # ONLINE, ISOLATED, DEGRADED, MAINTENANCE
    risk_level: Mapped[str] = mapped_column(
        String(50), default="LOW", nullable=False
    )  # LOW, MEDIUM, HIGH, CRITICAL
    metadata_json: Mapped[str] = mapped_column(
        Text, default="{}", nullable=False
    )  # JSON attributes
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

    events: Mapped[list["MockInfrastructureEvent"]] = relationship(
        "MockInfrastructureEvent", back_populates="asset", lazy="selectin"
    )


class MockInfrastructureAccount(Base):
    """Synthetic enterprise customer / user account holding records."""

    __tablename__ = "mock_infrastructure_accounts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_number: Mapped[str] = mapped_column(
        String(50), unique=True, index=True, nullable=False
    )  # e.g. ACCT-9824-1102
    customer_name: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    balance: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    currency: Mapped[str] = mapped_column(String(10), default="EUR", nullable=False)
    account_status: Mapped[str] = mapped_column(
        String(50), default="ACTIVE", index=True, nullable=False
    )  # ACTIVE, LOCKED, SUSPENDED, FLAGGED_FRAUD
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_ip: Mapped[str | None] = mapped_column(String(50), nullable=True)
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

    events: Mapped[list["MockInfrastructureEvent"]] = relationship(
        "MockInfrastructureEvent", back_populates="account", lazy="selectin"
    )


class MockInfrastructureEvent(Base):
    """Synthetic security event or audit record."""

    __tablename__ = "mock_infrastructure_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("mock_infrastructure_assets.id", ondelete="SET NULL"),
        nullable=True,
    )
    account_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("mock_infrastructure_accounts.id", ondelete="SET NULL"),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(
        String(100), index=True, nullable=False
    )  # LOGIN_FAILED, LOGIN_SUCCESS, QUERY_EXPORT, HOST_ISOLATED, ACCOUNT_LOCKED, SESSION_REVOKED, IP_BLOCKED
    details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_ip: Mapped[str] = mapped_column(String(50), default="", nullable=False)
    target_resource: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    asset: Mapped[Optional["MockInfrastructureAsset"]] = relationship(
        "MockInfrastructureAsset", back_populates="events", lazy="selectin"
    )
    account: Mapped[Optional["MockInfrastructureAccount"]] = relationship(
        "MockInfrastructureAccount", back_populates="events", lazy="selectin"
    )


# General purpose aliases
MockAsset = MockInfrastructureAsset
MockAccount = MockInfrastructureAccount
MockEvent = MockInfrastructureEvent

# Backward compatibility aliases
MockBankAsset = MockInfrastructureAsset
MockBankAccount = MockInfrastructureAccount
MockBankEvent = MockInfrastructureEvent

