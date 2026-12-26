import hashlib
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, get_incident_for_user
from app.core.config import settings
from app.db.session import get_db_session
from app.models.compliance import Report
from app.models.incident import Incident
from app.models.user import User
from app.schemas.compliance import ReportCreate, ReportResponse
from app.services import artifacts
from app.services.report_service import ReportService

router = APIRouter()


def _to_report_response(report: Any) -> ReportResponse:
    return ReportResponse(
        id=report.id,
        incident_id=report.incident_id,
        title=report.title,
        report_type=report.report_type,
        report_version=getattr(report, "report_version", "1.0"),
        file_path=report.file_path,
        sha256=report.sha256,
        generated_by=report.generated_by,
        generated_at=report.generated_at,
        verification_seal=report.verification_seal,
        download_url=f"/api/v1/reports/{report.id}/download",
        created_at=report.created_at,
    )


@router.post("", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
async def create_report(
    data: ReportCreate,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Generate an authoritative 21-section PDF incident report from actual database records.
    Calculates SHA-256 byte checksum and records generation in the tamper-evident hash chain.
    """
    if not data.incident_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="incident_id is required to generate a report",
        )
    await get_incident_for_user(data.incident_id, session, current_user)
    try:
        report = await ReportService.generate_incident_report(
            session=session,
            incident_id=data.incident_id,
            title=data.title,
            report_type=data.report_type,
            report_version=getattr(data, "report_version", "1.0"),
            actor=current_user.username,
        )
        return _to_report_response(report)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail="Unable to generate report.") from e


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Retrieve metadata for a specific incident report."""
    report = await ReportService.get_report_by_id(session, report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")
    await get_incident_for_user(report.incident_id, session, current_user)
    return _to_report_response(report)


@router.get("/{report_id}/download")
async def download_report_pdf(
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> FileResponse:
    """
    Download the generated PDF report with validated SHA-256 integrity and MIME headers.
    """
    report = await ReportService.get_report_by_id(session, report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")
    await get_incident_for_user(report.incident_id, session, current_user)

    root = (Path(settings.STORAGE_DIR) / "reports").resolve()
    file_path = root / str(report.incident_id) / f"{report.id}.pdf"
    await artifacts.restore(file_path, report.sha256)
    if (
        not file_path.is_file()
        or file_path.resolve() != file_path
        or Path(report.file_path).resolve() != file_path
    ):
        raise HTTPException(404, "Report unavailable.")
    with file_path.open("rb") as handle:
        if hashlib.file_digest(handle, "sha256").hexdigest() != report.sha256:
            raise HTTPException(409, "Report integrity check failed.")

    clean_filename = f"PacketPatrol-Incident-{report.incident_id}-{report.report_type}-v{getattr(report, 'report_version', '1.0')}.pdf"

    return FileResponse(
        path=file_path,
        media_type="application/pdf",
        filename=clean_filename,
        headers={
            "X-Report-SHA256": report.sha256,
            "X-Verification-Seal": report.verification_seal,
        },
    )


@router.get("", response_model=list[ReportResponse])
async def list_reports(
    incident_id: uuid.UUID | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """List reports, optionally filtered by incident, respecting workspace isolation."""
    if incident_id:
        await get_incident_for_user(incident_id, session, current_user)
        reports = await ReportService.get_reports_by_incident(session, incident_id)
        return [_to_report_response(r) for r in reports]

    if current_user.role == "LEAD":
        reports = await ReportService.list_reports(session, skip=skip, limit=limit)
        return [_to_report_response(r) for r in reports]

    # Security Analyst: only reports for incidents owned by them
    stmt = (
        select(Report)
        .join(Incident, Report.incident_id == Incident.id)
        .where(Incident.owner == current_user.username)
        .order_by(Report.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    res = await session.execute(stmt)
    reports = list(res.scalars().all())
    return [_to_report_response(r) for r in reports]
