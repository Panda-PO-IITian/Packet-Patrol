"""
Report Service coordinating report generation, persistence, hash chain recording, and retrieval.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.audit import AuditLog
from app.models.compliance import Report
from app.repositories.compliance_repository import ComplianceRepository
from app.repositories.incident_repository import IncidentRepository
from app.services import artifacts
from app.services.hash_chain_service import HashChainService
from app.services.report_engine import IncidentReportEngine


class ReportService:
    @classmethod
    async def generate_incident_report(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        title: str = "Incident Response & Regulatory Audit Report",
        report_type: str = "FULL_AUDIT",
        report_version: str = "1.0",
        actor: str = "lead_incident_commander",
    ) -> Report:
        """
        Generate a professional 21-section PDF from actual incident records,
        write to disk, compute SHA-256, store metadata in DB, and log to the hash chain.
        """
        inc_repo = IncidentRepository(session)
        incident = await inc_repo.get_by_id(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        # Load system audit logs relating to this incident
        audit_stmt = (
            select(AuditLog)
            .where(
                (AuditLog.entity_id == str(incident_id))
                | (AuditLog.details.contains(str(incident_id)))
            )
            .order_by(AuditLog.timestamp.desc())
            .limit(25)
        )
        audit_res = await session.execute(audit_stmt)
        audit_logs = list(audit_res.scalars().all())

        # Generate the PDF document
        engine = IncidentReportEngine()
        pdf_bytes, sha256_hash, verification_seal, chain_status = await engine.generate_pdf(
            incident=incident,
            report_title=title,
            report_version=report_version,
            generated_by=f"PacketPatrol Report Engine v{report_version} ({actor})",
            session=session,
            audit_logs=audit_logs,
        )

        # Ensure directory exists on disk
        report_id = uuid.uuid4()
        storage_base = Path(settings.STORAGE_DIR) / "reports" / str(incident_id)
        storage_base.mkdir(parents=True, exist_ok=True)

        file_path = storage_base / f"{report_id}.pdf"
        await artifacts.persist(pdf_bytes)
        with open(file_path, "wb") as f:
            f.write(pdf_bytes)

        now = datetime.now(UTC)
        report = Report(
            id=report_id,
            incident_id=incident_id,
            title=title,
            report_type=report_type,
            report_version=report_version,
            file_path=str(file_path).replace("\\", "/"),
            sha256=sha256_hash,
            generated_by=f"PacketPatrol Report Engine v{report_version} ({actor})",
            generated_at=now,
            verification_seal=verification_seal,
        )
        comp_repo = ComplianceRepository(session)
        created_report = await comp_repo.create_report(report)

        # Append timeline event to tamper-evident hash chain
        await HashChainService.record_report(
            session=session,
            incident_id=incident_id,
            report_id=report_id,
            report_type=report_type,
            actor=actor,
        )

        # Create system AuditLog entry
        audit_entry = AuditLog(
            id=uuid.uuid4(),
            entity_type="REPORT",
            entity_id=str(report_id),
            action="GENERATE_REPORT",
            performed_by=actor,
            details=json.dumps({
                "report_id": str(report_id),
                "incident_id": str(incident_id),
                "title": title,
                "sha256": sha256_hash,
                "chain_status": chain_status,
                "report_version": report_version,
            }),
            timestamp=now,
        )
        session.add(audit_entry)
        await session.commit()

        return created_report

    @classmethod
    async def get_report_by_id(
        cls, session: AsyncSession, report_id: uuid.UUID
    ) -> Report | None:
        comp_repo = ComplianceRepository(session)
        return await comp_repo.get_report_by_id(report_id)

    @classmethod
    async def get_reports_by_incident(
        cls, session: AsyncSession, incident_id: uuid.UUID
    ) -> list[Report]:
        comp_repo = ComplianceRepository(session)
        return await comp_repo.get_reports_by_incident(incident_id)

    @classmethod
    async def list_reports(
        cls, session: AsyncSession, skip: int = 0, limit: int = 50
    ) -> list[Report]:
        comp_repo = ComplianceRepository(session)
        return await comp_repo.list_reports(skip=skip, limit=limit)
