"""Repository for MITRE ATT&CK techniques and incident mappings."""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.standards import AttackTechnique, IncidentTechnique


class StandardsRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def list_techniques(
        self, skip: int = 0, limit: int = 100, tactic: str | None = None, search: str | None = None
    ) -> list[AttackTechnique]:
        stmt = select(AttackTechnique)
        if tactic:
            stmt = stmt.where(AttackTechnique.tactic == tactic)
        if search:
            stmt = stmt.where(
                AttackTechnique.name.ilike(f"%{search}%") | AttackTechnique.id.ilike(f"%{search}%")
            )
        stmt = stmt.order_by(AttackTechnique.id.asc()).offset(skip).limit(limit)
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_technique_by_id(self, technique_id: str) -> AttackTechnique | None:
        stmt = select(AttackTechnique).where(AttackTechnique.id == technique_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_incident_techniques(self, incident_id: uuid.UUID) -> list[IncidentTechnique]:
        stmt = (
            select(IncidentTechnique)
            .where(IncidentTechnique.incident_id == incident_id)
            .order_by(IncidentTechnique.created_at.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def add_incident_technique(
        self, incident_technique: IncidentTechnique
    ) -> IncidentTechnique:
        self.session.add(incident_technique)
        await self.session.commit()
        await self.session.refresh(incident_technique)
        return incident_technique

    async def add_technique(self, technique: AttackTechnique) -> AttackTechnique:
        self.session.add(technique)
        await self.session.commit()
        await self.session.refresh(technique)
        return technique

