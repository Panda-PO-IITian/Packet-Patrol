"""Repository for Findings, Evidence, and IOCs database operations."""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.investigation import IOC, Evidence, Finding


class InvestigationRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def get_findings(self, incident_id: uuid.UUID) -> list[Finding]:
        stmt = (
            select(Finding)
            .where(Finding.incident_id == incident_id)
            .order_by(Finding.created_at.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def add_finding(self, finding: Finding) -> Finding:
        self.session.add(finding)
        await self.session.commit()
        await self.session.refresh(finding)
        return finding

    async def get_evidence(self, incident_id: uuid.UUID) -> list[Evidence]:
        stmt = (
            select(Evidence)
            .where(Evidence.incident_id == incident_id)
            .order_by(Evidence.collected_at.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def add_evidence(self, evidence: Evidence) -> Evidence:
        self.session.add(evidence)
        await self.session.commit()
        await self.session.refresh(evidence)
        return evidence

    async def get_iocs(self, incident_id: uuid.UUID) -> list[IOC]:
        stmt = select(IOC).where(IOC.incident_id == incident_id).order_by(IOC.created_at.asc())
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def add_ioc(self, ioc: IOC) -> IOC:
        self.session.add(ioc)
        await self.session.commit()
        await self.session.refresh(ioc)
        return ioc
