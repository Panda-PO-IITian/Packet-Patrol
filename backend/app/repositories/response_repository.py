"""Repository for Response Actions and Approvals."""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.response_action import ActionApproval, ResponseAction


class ResponseRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def get_actions_by_incident(self, incident_id: uuid.UUID) -> list[ResponseAction]:
        stmt = (
            select(ResponseAction)
            .where(ResponseAction.incident_id == incident_id)
            .order_by(ResponseAction.created_at.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def add_action(self, action: ResponseAction) -> ResponseAction:
        self.session.add(action)
        await self.session.commit()
        await self.session.refresh(action)
        return action

    async def get_approvals(self, action_id: uuid.UUID) -> list[ActionApproval]:
        stmt = (
            select(ActionApproval)
            .where(ActionApproval.response_action_id == action_id)
            .order_by(ActionApproval.created_at.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
