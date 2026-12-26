"""Repository for Compliance Assessments and Audit Reports."""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.compliance import ComplianceAssessment, Report


class ComplianceRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def get_assessments_by_incident(self, incident_id: uuid.UUID) -> list[ComplianceAssessment]:
        stmt = (
            select(ComplianceAssessment)
            .where(ComplianceAssessment.incident_id == incident_id)
            .order_by(ComplianceAssessment.created_at.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_latest_assessment(self, incident_id: uuid.UUID) -> ComplianceAssessment | None:
        stmt = (
            select(ComplianceAssessment)
            .where(ComplianceAssessment.incident_id == incident_id)
            .order_by(ComplianceAssessment.created_at.desc())
            .limit(1)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def add_assessment(self, assessment: ComplianceAssessment) -> ComplianceAssessment:
        self.session.add(assessment)
        await self.session.commit()
        await self.session.refresh(assessment)
        return assessment

    async def update_assessment(self, assessment: ComplianceAssessment) -> ComplianceAssessment:
        self.session.add(assessment)
        await self.session.commit()
        await self.session.refresh(assessment)
        return assessment

    async def create_report(self, report: Report) -> Report:
        self.session.add(report)
        await self.session.commit()
        await self.session.refresh(report)
        return report

    async def get_report_by_id(self, report_id: uuid.UUID) -> Report | None:
        stmt = select(Report).where(Report.id == report_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_reports(self, skip: int = 0, limit: int = 50) -> list[Report]:
        stmt = select(Report).order_by(Report.created_at.desc()).offset(skip).limit(limit)
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
    async def get_reports_by_incident(self, incident_id: uuid.UUID) -> list[Report]:
        stmt = (
            select(Report)
            .where(Report.incident_id == incident_id)
            .order_by(Report.created_at.desc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

