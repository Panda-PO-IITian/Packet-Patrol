"""Repository for Incident and IncidentEvent database operations."""

import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.incident import Incident, IncidentEvent


class IncidentRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def create(self, incident: Incident) -> Incident:
        self.session.add(incident)
        await self.session.commit()
        await self.session.refresh(incident)
        return incident

    async def get_by_id(self, incident_id: uuid.UUID) -> Incident | None:
        stmt = select(Incident).where(Incident.id == incident_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_incidents(
        self,
        skip: int = 0,
        limit: int = 50,
        status: str | None = None,
        severity: str | None = None,
        incident_type: str | None = None,
        owner: str | None = None,
        assigned_user_id: uuid.UUID | None = None,
        is_archived: bool | None = False,
        case_view: str | None = None,
        analyst_workspace_user: tuple[str, uuid.UUID | None] | None = None,
    ) -> tuple[list[Incident], int]:
        stmt = select(Incident)
        count_stmt = select(func.count(Incident.id))

        # 4 Canonical Case Views: all, active, archived, closed
        if case_view:
            normalized_view = case_view.lower().strip()
            if normalized_view == "all":
                pass  # returns all cases regardless of archive or closure state
            elif normalized_view == "active":
                stmt = stmt.where(Incident.is_archived.is_(False), Incident.status != "CLOSED")
                count_stmt = count_stmt.where(Incident.is_archived.is_(False), Incident.status != "CLOSED")
            elif normalized_view == "archived":
                stmt = stmt.where(Incident.is_archived.is_(True))
                count_stmt = count_stmt.where(Incident.is_archived.is_(True))
            elif normalized_view == "closed":
                stmt = stmt.where(Incident.is_archived.is_(False), Incident.status == "CLOSED")
                count_stmt = count_stmt.where(Incident.is_archived.is_(False), Incident.status == "CLOSED")
        elif is_archived is not None:
            stmt = stmt.where(Incident.is_archived == is_archived)
            count_stmt = count_stmt.where(Incident.is_archived == is_archived)

        if status:
            stmt = stmt.where(Incident.status == status)
            count_stmt = count_stmt.where(Incident.status == status)
        if severity:
            stmt = stmt.where(Incident.severity == severity)
            count_stmt = count_stmt.where(Incident.severity == severity)
        if incident_type:
            stmt = stmt.where(Incident.incident_type == incident_type)
            count_stmt = count_stmt.where(Incident.incident_type == incident_type)

        # Canonical Analyst Workspace Isolation: owner == current_user OR assigned_user_id == current_user
        if analyst_workspace_user:
            username, u_id = analyst_workspace_user
            if u_id:
                ws_filter = or_(Incident.owner == username, Incident.assigned_user_id == u_id)
            else:
                ws_filter = Incident.owner == username
            stmt = stmt.where(ws_filter)
            count_stmt = count_stmt.where(ws_filter)
        else:
            if owner:
                stmt = stmt.where(Incident.owner == owner)
                count_stmt = count_stmt.where(Incident.owner == owner)
            if assigned_user_id:
                stmt = stmt.where(Incident.assigned_user_id == assigned_user_id)
                count_stmt = count_stmt.where(Incident.assigned_user_id == assigned_user_id)

        stmt = stmt.order_by(Incident.created_at.desc()).offset(skip).limit(limit)

        items_result = await self.session.execute(stmt)
        count_result = await self.session.execute(count_stmt)

        return list(items_result.scalars().all()), count_result.scalar_one()

    async def get_metrics(
        self,
        owner: str | None = None,
        assigned_user_id: uuid.UUID | None = None,
        analyst_workspace_user: tuple[str, uuid.UUID | None] | None = None,
    ) -> dict[str, int]:
        from sqlalchemy import case

        stmt = select(
            func.count(Incident.id).label("total"),
            func.count(case(((Incident.status != "CLOSED") & (Incident.is_archived.is_(False)), 1))).label("active"),
            func.count(case(((Incident.status != "CLOSED") & (Incident.is_archived.is_(False)) & (Incident.severity == "CRITICAL"), 1))).label("critical"),
            func.count(case(((Incident.status != "CLOSED") & (Incident.is_archived.is_(False)) & (Incident.severity == "HIGH"), 1))).label("high"),
            func.count(case(((Incident.status != "CLOSED") & (Incident.is_archived.is_(False)) & (Incident.severity == "MEDIUM"), 1))).label("medium"),
            func.count(case(((Incident.status != "CLOSED") & (Incident.is_archived.is_(False)) & (Incident.severity == "LOW"), 1))).label("low"),
            func.count(case(((Incident.status == "CONTAINED") & (Incident.is_archived.is_(False)), 1))).label("contained"),
            func.count(case(((Incident.status == "CLOSED") & (Incident.is_archived.is_(False)), 1))).label("closed"),
        ).where(Incident.is_archived.is_(False))

        archived_stmt = select(func.count(Incident.id)).where(Incident.is_archived.is_(True))

        if analyst_workspace_user:
            username, u_id = analyst_workspace_user
            if u_id:
                ws_filter = or_(Incident.owner == username, Incident.assigned_user_id == u_id)
            else:
                ws_filter = Incident.owner == username
            stmt = stmt.where(ws_filter)
            archived_stmt = archived_stmt.where(ws_filter)
        else:
            if owner:
                stmt = stmt.where(Incident.owner == owner)
                archived_stmt = archived_stmt.where(Incident.owner == owner)
            if assigned_user_id:
                stmt = stmt.where(Incident.assigned_user_id == assigned_user_id)
                archived_stmt = archived_stmt.where(Incident.assigned_user_id == assigned_user_id)

        res = await self.session.execute(stmt)
        row = res.one()

        archived_res = await self.session.execute(archived_stmt)
        archived_count = archived_res.scalar_one()

        return {
            "total": row.total or 0,
            "active": row.active or 0,
            "critical": row.critical or 0,
            "high": row.high or 0,
            "medium": row.medium or 0,
            "low": row.low or 0,
            "contained": row.contained or 0,
            "closed": row.closed or 0,
            "archived": archived_count or 0,
        }

    async def update(self, incident: Incident) -> Incident:
        await self.session.commit()
        await self.session.refresh(incident)
        return incident

    async def get_events(self, incident_id: uuid.UUID) -> list[IncidentEvent]:
        stmt = (
            select(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.sequence_number.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_latest_event(self, incident_id: uuid.UUID) -> IncidentEvent | None:
        stmt = (
            select(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.sequence_number.desc())
            .limit(1)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def add_event(self, event: IncidentEvent) -> IncidentEvent:
        self.session.add(event)
        await self.session.commit()
        await self.session.refresh(event)
        return event
