from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.mock_infrastructure import (
    MockInfrastructureAccount,
    MockInfrastructureAsset,
    MockInfrastructureEvent,
)


class MockInfrastructureRepository:
    """Repository managing synthetic enterprise mock infrastructure assets, accounts, and security events."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_asset_by_name(self, name: str) -> MockInfrastructureAsset | None:
        """Find an asset by exact or partial name, handling hyphens and variations."""
        stmt = select(MockInfrastructureAsset).where(MockInfrastructureAsset.asset_name == name)
        res = await self.session.execute(stmt)
        asset = res.scalar_one_or_none()
        if not asset:
            stmt = select(MockInfrastructureAsset).where(
                MockInfrastructureAsset.asset_name.ilike(f"%{name}%")
            )
            res = await self.session.execute(stmt)
            asset = res.scalar_one_or_none()
        if not asset:
            alt_name = name.replace(" ", "-")
            stmt = select(MockInfrastructureAsset).where(
                MockInfrastructureAsset.asset_name.ilike(f"%{alt_name}%")
            )
            res = await self.session.execute(stmt)
            asset = res.scalar_one_or_none()
        if not asset:
            alt_name2 = name.replace("-", " ")
            stmt = select(MockInfrastructureAsset).where(
                MockInfrastructureAsset.asset_name.ilike(f"%{alt_name2}%")
            )
            res = await self.session.execute(stmt)
            asset = res.scalar_one_or_none()
        return asset

    async def get_asset_by_id(self, asset_id: uuid.UUID) -> MockInfrastructureAsset | None:
        return await self.session.get(MockInfrastructureAsset, asset_id)

    async def list_assets(self) -> list[MockInfrastructureAsset]:
        stmt = select(MockInfrastructureAsset).order_by(MockInfrastructureAsset.asset_name)
        res = await self.session.execute(stmt)
        return list(res.scalars().all())

    async def update_asset_status(
        self, asset_id: uuid.UUID, status: str
    ) -> MockInfrastructureAsset | None:
        asset = await self.get_asset_by_id(asset_id)
        if asset:
            asset.status = status
            asset.updated_at = datetime.now(UTC)
            await self.session.flush()
        return asset

    async def get_account_by_number(self, account_number: str) -> MockInfrastructureAccount | None:
        stmt = select(MockInfrastructureAccount).where(
            MockInfrastructureAccount.account_number == account_number
        )
        res = await self.session.execute(stmt)
        return res.scalar_one_or_none()

    async def get_account_by_id(self, account_id: uuid.UUID) -> MockInfrastructureAccount | None:
        return await self.session.get(MockInfrastructureAccount, account_id)

    async def list_accounts(self) -> list[MockInfrastructureAccount]:
        stmt = select(MockInfrastructureAccount).order_by(MockInfrastructureAccount.account_number)
        res = await self.session.execute(stmt)
        return list(res.scalars().all())

    async def update_account_status(
        self, account_id: uuid.UUID, status: str
    ) -> MockInfrastructureAccount | None:
        account = await self.get_account_by_id(account_id)
        if account:
            account.account_status = status
            account.updated_at = datetime.now(UTC)
            await self.session.flush()
        return account

    async def record_event(
        self,
        event_type: str,
        details: str,
        source_ip: str = "127.0.0.1",
        target_resource: str = "",
        is_suspicious: bool = False,
        asset_id: uuid.UUID | None = None,
        account_id: uuid.UUID | None = None,
    ) -> MockInfrastructureEvent:
        event = MockInfrastructureEvent(
            id=uuid.uuid4(),
            asset_id=asset_id,
            account_id=account_id,
            event_type=event_type,
            details=details,
            source_ip=source_ip,
            target_resource=target_resource,
            is_suspicious=is_suspicious,
            timestamp=datetime.now(UTC),
            created_at=datetime.now(UTC),
        )
        self.session.add(event)
        await self.session.flush()
        return event

    async def ensure_default_infrastructure(self) -> tuple[int, int]:
        assets_added = accounts_added = 0
        assets_seed = [
            {
                "asset_name": "Core Customer DB",
                "asset_type": "DATABASE",
                "ip_address": "10.100.4.15",
                "subnet": "10.100.4.0/24",
                "status": "ONLINE",
                "risk_level": "HIGH",
                "metadata_json": json.dumps({"schema": "customer_records", "records": 2450}),
            },
            {
                "asset_name": "Authentication Server",
                "asset_type": "AUTH_SERVER",
                "ip_address": "10.100.4.10",
                "subnet": "10.100.4.0/24",
                "status": "ONLINE",
                "risk_level": "CRITICAL",
                "metadata_json": json.dumps({"domain": "corp.internal", "protocol": "OAuth/OIDC"}),
            },
            {
                "asset_name": "Transaction DB",
                "asset_type": "DATABASE",
                "ip_address": "10.100.4.30",
                "subnet": "10.100.4.0/24",
                "status": "ONLINE",
                "risk_level": "CRITICAL",
                "metadata_json": json.dumps({"engine": "PostgreSQL", "partitioning": "monthly"}),
            },
            {
                "asset_name": "Enterprise API Gateway",
                "asset_type": "API_GATEWAY",
                "ip_address": "10.100.4.20",
                "subnet": "10.100.4.0/24",
                "status": "ONLINE",
                "risk_level": "HIGH",
                "metadata_json": json.dumps({"gateway": "Kong-Enterprise", "endpoints": 48}),
            },
        ]

        for a in assets_seed:
            existing = await self.get_asset_by_name(a["asset_name"])
            if not existing:
                asset = MockInfrastructureAsset(
                    id=uuid.uuid4(),
                    asset_name=a["asset_name"],
                    asset_type=a["asset_type"],
                    ip_address=a["ip_address"],
                    subnet=a["subnet"],
                    status=a["status"],
                    risk_level=a["risk_level"],
                    metadata_json=a["metadata_json"],
                    created_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                )
                self.session.add(asset)
                assets_added += 1

        accounts_seed = [
            {
                "account_number": "ACCT-9824-1102",
                "customer_name": "Demo Customer 01",
                "email": "customer01@example.invalid",
                "balance": 15420.50,
                "currency": "EUR",
                "account_status": "ACTIVE",
            },
            {
                "account_number": "ACCT-4421-9981",
                "customer_name": "Demo Customer 02",
                "email": "customer02@example.invalid",
                "balance": 89200.00,
                "currency": "EUR",
                "account_status": "ACTIVE",
            },
            {
                "account_number": "svc_db_replication",
                "customer_name": "Database Replication Service Identity",
                "email": "replication@example.invalid",
                "balance": 0.0,
                "currency": "EUR",
                "account_status": "ACTIVE",
            },
        ]

        for acc in accounts_seed:
            existing = await self.get_account_by_number(acc["account_number"])
            if not existing:
                account = MockInfrastructureAccount(
                    id=uuid.uuid4(),
                    account_number=acc["account_number"],
                    customer_name=acc["customer_name"],
                    email=acc["email"],
                    balance=acc["balance"],
                    currency=acc["currency"],
                    account_status=acc["account_status"],
                    created_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                )
                self.session.add(account)
                accounts_added += 1

        await self.session.flush()
        return assets_added, accounts_added


# Backward compatibility alias
MockBankRepository = MockInfrastructureRepository
