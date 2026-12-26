"""Repository for Knowledge Sources and Documents."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.knowledge import KnowledgeSource


class KnowledgeRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def list_sources(self) -> list[KnowledgeSource]:
        stmt = select(KnowledgeSource).order_by(KnowledgeSource.name.asc())
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
