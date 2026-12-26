import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, get_incident_for_user, require_lead
from app.core.config import settings
from app.db.session import get_db_session
from app.models.incident import Incident
from app.models.investigation import Evidence
from app.models.response_action import ActionApproval, ResponseAction
from app.models.standards import IncidentTechnique
from app.models.user import User
from app.repositories.compliance_repository import ComplianceRepository
from app.repositories.incident_repository import IncidentRepository
from app.repositories.investigation_repository import InvestigationRepository
from app.repositories.response_repository import ResponseRepository
from app.repositories.standards_repository import StandardsRepository
from app.schemas.attack_graph import (
    AttackGraphResponse,
)
from app.schemas.compliance import (
    ComplianceAssessmentRequest,
    ComplianceResponse,
    ReportCreate,
    ReportResponse,
    UpdateAwarenessTimestampRequest,
    UpdateReviewStatusRequest,
)
from app.schemas.incident import (
    ArchiveIncidentRequest,
    IncidentCreate,
    IncidentListResponse,
    IncidentMetricsResponse,
    IncidentResponse,
    IncidentSeverity,
    IncidentStatus,
    IncidentUpdate,
    VerifyChainResponse,
)
from app.schemas.investigation import (
    EvidenceCreate,
    EvidenceResponse,
    FindingResponse,
    IOCResponse,
    TimelineEventResponse,
)
from app.schemas.response_action import (
    ActionDecisionRequest,
    PendingApprovalSummary,
    RequestApprovalRequest,
    ResponseActionResponse,
)
from app.schemas.standards import IncidentTechniqueCreate, IncidentTechniqueResponse
from app.services import artifacts
from app.services.attack_graph_service import AttackGraphService
from app.services.compliance_service import ComplianceService
from app.services.event_stream_service import EventStreamService
from app.services.hash_chain_service import HashChainService
from app.services.incident_service import IncidentService
from app.services.investigation_service import InvestigationService
from app.services.mock_infrastructure_service import MockInfrastructureService
from app.services.report_service import ReportService
from app.services.triage_service import TriageService

router = APIRouter()

MAX_UPLOAD_SIZE = 10 * 1024 * 1024  # 10MB
ALLOWED_EVIDENCE_TYPES = {
    "LOG",
    "PCAP",
    "MEMORY_DUMP",
    "DISK_IMAGE",
    "CONFIG",
    "DATABASE_EXTRACT",
    "DOCUMENT",
    "FORENSIC_ARTIFACT",
}


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident(
    data: IncidentCreate,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Creates an incident with server-authoritative ownership.
    - Security Analyst: ownership and assignment automatically forced to the authenticated analyst.
    - SOC/IR Lead: can optionally assign to an active analyst account, defaulting to Lead if omitted.
    """
    if current_user.role == "LEAD":
        if data.owner:
            if data.owner == "c_harris":
                data.owner = "claire.harris"
            elif data.owner == "m_vance":
                data.owner = "marcus.vance"
            stmt = select(User).where(User.username == data.owner, User.is_active.is_(True))
            res = await session.execute(stmt)
            assignee = res.scalar_one_or_none()
            if not assignee:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Assignee '{data.owner}' is not an active user account.",
                )
        else:
            data.owner = current_user.username
    else:
        # Security Analyst: ownership and assignment automatically forced to themselves
        data.owner = current_user.username

    service = IncidentService(session)
    return await service.create_incident(data, creator=current_user.username)


@router.get("", response_model=IncidentListResponse)
async def list_incidents(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    status: IncidentStatus | None = None,
    severity: IncidentSeverity | None = None,
    incident_type: str | None = None,
    owner: str | None = None,
    assigned_user_id: uuid.UUID | None = None,
    archived: bool | None = Query(None, description="Filter by archived status; False for active, True for archived, None for all"),
    case_view: str | None = Query(None, description="Case view: 'all', 'active', 'archived', 'closed'"),
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Lists incidents honoring strict workspace isolation.
    - Security Analyst only retrieves incidents where owner == current_user OR assigned_user_id == current_user.
    - SOC/IR Lead has global access across all incidents and can filter by owner, assignee, or case view.
    """
    analyst_ws = (current_user.username, current_user.id) if current_user.role != "LEAD" else None
    effective_owner = None if current_user.role != "LEAD" else owner
    effective_user_id = None if current_user.role != "LEAD" else assigned_user_id

    effective_case_view = case_view
    effective_archived = archived
    if effective_case_view is None and effective_archived is None:
        if status:
            effective_archived = False
        else:
            effective_case_view = "active"

    service = IncidentService(session)
    items, total = await service.list_incidents(
        skip=skip,
        limit=limit,
        status=status,
        severity=severity,
        incident_type=incident_type,
        owner=effective_owner,
        assigned_user_id=effective_user_id,
        is_archived=effective_archived,
        case_view=effective_case_view,
        analyst_workspace_user=analyst_ws,
    )
    return IncidentListResponse(items=items, total=total, skip=skip, limit=limit)


@router.get("/metrics", response_model=IncidentMetricsResponse)
async def get_incident_metrics(
    owner: str | None = None,
    assigned_user_id: uuid.UUID | None = None,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Returns aggregate dashboard metrics calculated in SQL across all accessible incidents.
    - Security Analyst: scoped strictly to incidents where owner == current_user OR assigned_user_id == current_user.
    - SOC/IR Lead: global metrics across enterprise or filtered by analyst.
    """
    analyst_ws = (current_user.username, current_user.id) if current_user.role != "LEAD" else None
    effective_owner = None if current_user.role != "LEAD" else owner
    effective_user_id = None if current_user.role != "LEAD" else assigned_user_id
    service = IncidentService(session)
    metrics = await service.get_metrics(
        owner=effective_owner,
        assigned_user_id=effective_user_id,
        analyst_workspace_user=analyst_ws,
    )
    return IncidentMetricsResponse(**metrics)


@router.get("/analysts")
async def list_analysts_with_workload(
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Returns active analysts and their current incident workloads.
    """
    from sqlalchemy import func

    stmt = (
        select(User)
        .where(User.role == "ANALYST", User.is_active.is_(True))
        .order_by(User.full_name.asc())
    )
    res = await session.execute(stmt)
    analysts = res.scalars().all()

    workload = []
    for a in analysts:
        cnt_stmt = select(func.count(Incident.id)).where(
            (Incident.owner == a.username) | (Incident.assigned_user_id == a.id),
            Incident.is_archived.is_(False),
        )
        c_res = await session.execute(cnt_stmt)
        total_incidents = c_res.scalar_one()

        act_stmt = select(func.count(Incident.id)).where(
            (Incident.owner == a.username) | (Incident.assigned_user_id == a.id),
            Incident.status != "CLOSED",
            Incident.is_archived.is_(False),
        )
        act_res = await session.execute(act_stmt)
        active_incidents = act_res.scalar_one()

        workload.append({
            "id": str(a.id),
            "username": a.username,
            "full_name": a.full_name,
            "email": a.email,
            "role": a.role,
            "incident_count": total_incidents,
            "active_incident_count": active_incidents,
        })
    return workload


@router.get("/pending-approvals", response_model=list[PendingApprovalSummary])
async def list_pending_approvals(
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Retrieves all response actions currently in PENDING_APPROVAL status.
    - SOC/IR Lead retrieves all pending approval requests across the platform.
    - Security Analyst retrieves pending approval requests for their assigned workspace incidents.
    """
    stmt = (
        select(ResponseAction, Incident)
        .join(Incident, ResponseAction.incident_id == Incident.id)
        .where(ResponseAction.status == "PENDING_APPROVAL")
    )
    if current_user.role != "LEAD":
        stmt = stmt.where(Incident.owner == current_user.username)

    stmt = stmt.order_by(ResponseAction.created_at.desc())
    result = await session.execute(stmt)
    rows = result.all()

    summaries = []
    for action, incident in rows:
        summaries.append(
            PendingApprovalSummary(
                action_id=action.id,
                incident_id=incident.id,
                incident_title=incident.title,
                incident_severity=incident.severity,
                incident_owner=incident.owner,
                action=action.action,
                why=action.why,
                risk=action.risk,
                priority=action.priority,
                requested_by=action.requested_by,
                requested_to=action.requested_to,
                requested_at=action.requested_at,
            )
        )
    return summaries


@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    return await get_incident_for_user(incident_id, session, current_user)


@router.patch("/{incident_id}", response_model=IncidentResponse)
async def update_incident(
    incident_id: uuid.UUID,
    data: IncidentUpdate,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    incident = await get_incident_for_user(incident_id, session, current_user)
    if data.owner is not None and data.owner != incident.owner:
        if current_user.role != "LEAD":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Only SOC/IR Lead can assign or reassign incident ownership.",
            )
        if data.owner == "c_harris":
            data.owner = "claire.harris"
        elif data.owner == "m_vance":
            data.owner = "marcus.vance"
        stmt = select(User).where(User.username == data.owner, User.is_active.is_(True))
        res = await session.execute(stmt)
        assignee = res.scalar_one_or_none()
        if not assignee:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Assignee '{data.owner}' is not an active user account.",
            )
    previous_owner = incident.owner
    updated = await IncidentService(session).update_incident(incident_id, data, actor=current_user.username)
    if previous_owner != updated.owner:
        EventStreamService.register_incident_owner(incident_id, updated.owner)
        await EventStreamService.broadcast("incident_assigned", {
            "incident_id": str(incident_id),
            "previous_owner": previous_owner,
            "new_owner": updated.owner,
            "assigned_by": current_user.username,
        }, owner=updated.owner)
    return updated


@router.post("/{incident_id}/archive", response_model=IncidentResponse)
async def archive_incident(
    incident_id: uuid.UUID,
    payload: ArchiveIncidentRequest,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Archives an incident.
    - Restricted to SOC/IR Lead (Analyst attempts return 403 Forbidden).
    - Requires mandatory structured reason category and detail (if OTHER).
    """
    incident = await get_incident_for_user(incident_id, session, current_user)
    service = IncidentService(session)
    updated = await service.archive_incident(
        incident.id,
        actor=current_user.username,
        reason_category=payload.reason_category,
        reason_detail=payload.reason_detail,
    )
    return updated


@router.post("/{incident_id}/unarchive", response_model=IncidentResponse)
async def unarchive_incident(
    incident_id: uuid.UUID,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Restores an archived incident to active workspace.
    - Restricted to SOC/IR Lead (Analyst attempts return 403 Forbidden).
    """
    incident = await get_incident_for_user(incident_id, session, current_user)
    service = IncidentService(session)
    updated = await service.unarchive_incident(incident.id, actor=current_user.username)
    return updated


@router.post("/{incident_id}/analyze", response_model=IncidentResponse)
async def analyze_incident(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    service = TriageService(session)
    await service.analyze_incident(incident_id)
    repo = IncidentRepository(session)
    incident = await repo.get_by_id(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.post("/{incident_id}/investigate", response_model=IncidentResponse)
async def investigate_incident(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    service = InvestigationService(session)
    await service.investigate_incident(incident_id)
    repo = IncidentRepository(session)
    incident = await repo.get_by_id(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get("/{incident_id}/findings", response_model=list[FindingResponse])
async def get_incident_findings(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    repo = InvestigationRepository(session)
    return await repo.get_findings(incident_id)


@router.get("/{incident_id}/iocs", response_model=list[IOCResponse])
async def get_incident_iocs(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    repo = InvestigationRepository(session)
    return await repo.get_iocs(incident_id)


@router.get("/{incident_id}/techniques", response_model=list[IncidentTechniqueResponse])
async def get_incident_techniques(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    repo = StandardsRepository(session)
    return await repo.get_incident_techniques(incident_id)


@router.post(
    "/{incident_id}/techniques",
    response_model=IncidentTechniqueResponse,
    status_code=status.HTTP_201_CREATED,
)
async def map_incident_technique(
    incident_id: uuid.UUID,
    data: IncidentTechniqueCreate,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    standards_repo = StandardsRepository(session)
    technique = await standards_repo.get_technique_by_id(data.technique_id)
    if not technique:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid ATT&CK technique '{data.technique_id}'. Unverified ATT&CK mapping — analyst review required.",
        )

    mapping = IncidentTechnique(
        incident_id=incident_id,
        technique_id=technique.id,
        confidence=data.confidence,
        rationale=data.rationale or f"Correlated with incident indicators and MITRE tactic {technique.tactic}.",
        created_at=datetime.now(UTC),
    )
    saved = await standards_repo.add_incident_technique(mapping)
    return saved


@router.get("/{incident_id}/timeline", response_model=list[TimelineEventResponse])
async def get_incident_timeline(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    repo = IncidentRepository(session)
    return await repo.get_events(incident_id)


@router.get("/{incident_id}/evidence", response_model=list[EvidenceResponse])
async def get_incident_evidence(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    repo = InvestigationRepository(session)
    return await repo.get_evidence(incident_id)


@router.get("/{incident_id}/response-actions", response_model=list[ResponseActionResponse])
async def get_incident_response_actions(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    repo = ResponseRepository(session)
    return await repo.get_actions_by_incident(incident_id)


@router.get("/{incident_id}/compliance", response_model=list[ComplianceResponse])
async def get_incident_compliance(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    incident = await get_incident_for_user(incident_id, session, current_user)
    inc_status = incident.status if incident else None

    repo = ComplianceRepository(session)
    assessments = await repo.get_assessments_by_incident(incident_id)
    if not assessments:
        if incident:
            assessment = await ComplianceService.assess_incident(
                session=session,
                incident_id=incident_id,
                awareness_timestamp=incident.awareness_timestamp,
                incident_type=incident.incident_type,
                severity=incident.severity,
                record_timeline=False,
            )
            return [ComplianceService.to_response_dict(assessment, incident_status=inc_status)]
    return [ComplianceService.to_response_dict(a, incident_status=inc_status) for a in assessments]


@router.post("/{incident_id}/compliance/assess", response_model=ComplianceResponse)
async def assess_incident_compliance(
    incident_id: uuid.UUID,
    data: ComplianceAssessmentRequest,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    try:
        res = await ComplianceService.assess_incident(
            session=session,
            incident_id=incident_id,
            **data.model_dump(),
        )
        return ComplianceService.to_response_dict(res)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.patch("/{incident_id}/compliance/awareness-timestamp", response_model=ComplianceResponse)
async def update_compliance_awareness_timestamp(
    incident_id: uuid.UUID,
    data: UpdateAwarenessTimestampRequest,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    try:
        res = await ComplianceService.update_awareness_timestamp(
            session=session,
            incident_id=incident_id,
            new_awareness_timestamp=data.new_awareness_timestamp,
            reason=data.reason,
            actor=current_user.username,
        )
        return ComplianceService.to_response_dict(res)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.patch("/{incident_id}/compliance/review", response_model=ComplianceResponse)
@router.patch("/{incident_id}/compliance/review-status", response_model=ComplianceResponse)
async def update_compliance_review_status(
    incident_id: uuid.UUID,
    data: UpdateReviewStatusRequest,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    try:
        res = await ComplianceService.update_review_status(
            session=session,
            incident_id=incident_id,
            review_status=data.review_status,
            notes=data.notes,
            reviewer=current_user.username,
        )
        return ComplianceService.to_response_dict(res)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.post("/{incident_id}/verify-chain", response_model=VerifyChainResponse)
async def verify_incident_chain(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    repo = IncidentRepository(session)
    events = await repo.get_events(incident_id)
    verification = HashChainService.verify_chain(events)

    return VerifyChainResponse(
        incident_id=incident_id,
        result=verification.get("result", "VALID" if verification["valid"] else "INTEGRITY CHECK FAILED"),
        valid=verification["valid"],
        total_events=verification["total_events"],
        broken_at_sequence=verification["broken_at_sequence"],
        algorithm="SHA-256",
        message=verification["message"],
    )


@router.post("/{incident_id}/timeline/tamper")
async def tamper_incident_chain(
    incident_id: uuid.UUID,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Deliberately tampers with an event's payload to simulate unauthorized audit ledger modification."""
    if settings.ENVIRONMENT == "production":
        raise HTTPException(403, "Timeline simulation is disabled in production.")
    await get_incident_for_user(incident_id, session, current_user)
    repo = IncidentRepository(session)
    events = await repo.get_events(incident_id)
    if not events:
        raise HTTPException(status_code=400, detail="Cannot tamper: no events recorded yet in chain.")

    # Tamper with the earliest available event
    target = sorted(events, key=lambda e: e.sequence_number)[0]
    if "[UNAUTHORIZED_DATABASE_EDIT]" not in target.description:
        target.description = f"{target.description} [UNAUTHORIZED_DATABASE_EDIT]"
        target.canonical_payload = json.dumps({"action": "TAMPERED_WITHOUT_HASH_UPDATE", "original": target.canonical_payload})
    else:
        # If already marked, mutate payload further
        target.canonical_payload = json.dumps({"action": "TAMPERED_PAYLOAD_MUTATED", "timestamp": str(uuid.uuid4())})

    session.add(target)
    await session.commit()

    try:
        await EventStreamService.broadcast(
            "chain_tampered",
            {
                "incident_id": str(incident_id),
                "sequence_number": target.sequence_number,
                "message": f"Block #{target.sequence_number} payload was modified without hash recalculation.",
            },
        )
    except Exception:
        pass

    return {
        "status": "tampered",
        "incident_id": str(incident_id),
        "tampered_sequence": target.sequence_number,
        "message": f"Block #{target.sequence_number} payload was maliciously modified in database. Run chain verification to witness detection.",
    }


@router.post("/{incident_id}/timeline/repair")
async def repair_incident_chain(
    incident_id: uuid.UUID,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Restores mathematical consistency to the hash chain by recalculating sequential SHA-256 links."""
    if settings.ENVIRONMENT == "production":
        raise HTTPException(403, "Timeline simulation is disabled in production.")
    await get_incident_for_user(incident_id, session, current_user)
    repo = IncidentRepository(session)
    events = await repo.get_events(incident_id)
    if not events:
        raise HTTPException(status_code=400, detail="No events to repair.")

    sorted_events = sorted(events, key=lambda e: e.sequence_number)
    prev_hash = HashChainService.GENESIS_PREV_HASH

    for ev in sorted_events:
        # Strip out tamper string if present
        if "[UNAUTHORIZED_DATABASE_EDIT]" in ev.description:
            ev.description = ev.description.replace(" [UNAUTHORIZED_DATABASE_EDIT]", "")
            try:
                parsed = json.loads(ev.canonical_payload)
                if isinstance(parsed, dict) and "original" in parsed:
                    ev.canonical_payload = parsed["original"]
            except Exception:
                pass

        ev.previous_hash = prev_hash
        ev.current_hash = HashChainService.compute_event_hash(prev_hash, ev.canonical_payload)
        prev_hash = ev.current_hash
        session.add(ev)

    await session.commit()

    try:
        await EventStreamService.broadcast(
            "chain_repaired",
            {
                "incident_id": str(incident_id),
                "repaired_blocks": len(sorted_events),
                "message": f"Cryptographic integrity restored across all {len(sorted_events)} blocks.",
            },
        )
    except Exception:
        pass

    return {
        "status": "repaired",
        "incident_id": str(incident_id),
        "repaired_blocks": len(sorted_events),
        "message": f"Successfully restored valid cryptographic signatures across all {len(sorted_events)} blocks.",
    }


@router.post("/{incident_id}/evidence", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def upload_incident_evidence(
    incident_id: uuid.UUID,
    data: EvidenceCreate,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)

    raw_filename = data.filename or "artifact.log"
    if ".." in raw_filename or "/" in raw_filename or "\\" in raw_filename or Path(raw_filename).name != raw_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: path traversal sequence detected",
        )

    if data.type.upper() not in ALLOWED_EVIDENCE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid evidence type '{data.type}'. Allowed types: {sorted(ALLOWED_EVIDENCE_TYPES)}",
        )

    collector = current_user.username
    content_bytes = (
        data.raw_content.encode("utf-8")
        if data.raw_content
        else f"[PACKETPATROL FORENSIC EVIDENCE ARTIFACT]\nIncident: {incident_id}\nFilename: {raw_filename}\nCollected: {datetime.now(UTC).isoformat()}\nCollector: {collector}\nType: {data.type}\n".encode()
    )

    if len(content_bytes) > MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=413,
            detail=f"Upload size {len(content_bytes)} bytes exceeds maximum allowed size of 10MB.",
        )

    sha256_hash = hashlib.sha256(content_bytes).hexdigest()
    storage_dir = Path(settings.STORAGE_DIR) / "evidence" / str(incident_id)
    storage_dir.mkdir(parents=True, exist_ok=True)
    file_path = storage_dir / f"{uuid.uuid4()}.bin"

    await artifacts.persist(content_bytes)
    with open(file_path, "xb") as f:
        f.write(content_bytes)

    ev_repo = InvestigationRepository(session)
    evidence = Evidence(
        incident_id=incident_id,
        filename=raw_filename,
        type=data.type,
        description=data.description or f"Forensic artifact collected for incident {incident_id}",
        source=data.source,
        collected_by=collector,
        collected_at=datetime.now(UTC),
        size=len(content_bytes),
        sha256=sha256_hash,
        storage_reference=str(file_path).replace("\\", "/"),
        integrity_status="VERIFIED",
    )
    created_ev = await ev_repo.add_evidence(evidence)

    await HashChainService.append_event(
        session=session,
        incident_id=incident_id,
        event_type="EVIDENCE",
        action="UPLOAD_FORENSIC_ARTIFACT",
        actor=collector,
        description=f"Uploaded evidence '{raw_filename}' (SHA-256: {sha256_hash}) by {collector}.",
        object_id=str(created_ev.id),
        payload_data={
            "evidence_id": str(created_ev.id),
            "filename": raw_filename,
            "sha256": sha256_hash,
            "size": len(content_bytes),
            "type": data.type,
            "storage_reference": f"evidence/{incident_id}/{file_path.name}",
        },
    )

    return created_ev


@router.post("/{incident_id}/response-actions/{action_id}/request-approval", response_model=ResponseActionResponse)
async def request_action_approval(
    incident_id: uuid.UUID,
    action_id: uuid.UUID,
    payload: RequestApprovalRequest | None = None,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Submits a response action for dual-control approval from an active SOC/IR Lead.
    - Captures authenticated analyst identity automatically.
    - Supports targeting a specific active Lead or defaulting to active Lead.
    - Prohibits self-approval or targeting oneself.
    - Emits real-time SSE notification and records audit event in hash chain.
    """
    await get_incident_for_user(incident_id, session, current_user)
    resp_repo = ResponseRepository(session)
    actions = await resp_repo.get_actions_by_incident(incident_id)
    target = next((a for a in actions if a.id == action_id), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"Response action {action_id} not found")

    if target.status in ("SIMULATED_EXECUTED", "REJECTED"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot request approval: action is already finalized with status '{target.status}'",
        )

    # Determine targeted active Lead
    lead_username: str
    if payload and payload.requested_to:
        candidate_username = payload.requested_to.strip().lower()
        if candidate_username == current_user.username:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot request approval from yourself.",
            )
        cand_res = await session.execute(
            select(User).where(User.username == candidate_username, User.role == "LEAD", User.is_active.is_(True))
        )
        cand_lead = cand_res.scalar_one_or_none()
        if not cand_lead:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Operator '{payload.requested_to}' is not an active Security Lead.",
            )
        lead_username = cand_lead.username
    else:
        # Default to first active Lead (excluding self if caller is a Lead)
        lead_stmt = select(User).where(User.role == "LEAD", User.is_active.is_(True))
        if current_user.role == "LEAD":
            lead_stmt = lead_stmt.where(User.username != current_user.username)
        lead_stmt = lead_stmt.order_by(User.created_at)
        lead_res = await session.execute(lead_stmt)
        active_lead = lead_res.scalars().first()
        if not active_lead:
            if current_user.role == "LEAD":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cannot request approval: no other active Security Lead exists to review this action.",
                )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active Security Lead available to authorize response action.",
            )
        lead_username = active_lead.username

    target.status = "PENDING_APPROVAL"
    target.requested_by = current_user.username
    target.requested_to = lead_username
    target.requested_at = datetime.now(UTC)

    session.add(target)
    await session.commit()
    await session.refresh(target)

    await HashChainService.append_event(
        session=session,
        incident_id=incident_id,
        event_type="APPROVAL_REQUEST",
        action="REQUEST_APPROVAL",
        actor=current_user.username,
        description=f"Operator {current_user.username} requested approval from Lead {lead_username} for {target.action}.",
        object_id=str(target.id),
        payload_data={
            "action": target.action,
            "requested_by": current_user.username,
            "requested_to": lead_username,
            "requested_at": target.requested_at.isoformat(),
        },
    )

    try:
        await EventStreamService.broadcast(
            "approval_requested",
            {
                "incident_id": str(incident_id),
                "action_id": str(target.id),
                "action": target.action,
                "requested_by": current_user.username,
                "requested_to": lead_username,
                "requested_at": target.requested_at.isoformat(),
                "status": "PENDING_APPROVAL",
            },
        )
    except Exception:
        pass

    return target


@router.post("/{incident_id}/response-actions/{action_id}/approve", response_model=ResponseActionResponse)
async def approve_response_action(
    incident_id: uuid.UUID,
    action_id: uuid.UUID,
    data: ActionDecisionRequest | None = None,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Approves and executes a consequential response action.
    STRICT RBAC: Only an authenticated SOC/IR Lead may approve. Analysts receive 403 Forbidden.
    Self-approval prohibited: A Lead cannot approve an action they requested.
    """
    await get_incident_for_user(incident_id, session, current_user)
    resp_repo = ResponseRepository(session)
    actions = await resp_repo.get_actions_by_incident(incident_id)
    target = next((a for a in actions if a.id == action_id), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"Response action {action_id} not found")

    if target.status in ("SIMULATED_EXECUTED", "REJECTED"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid approval state transition: action already finalized with status '{target.status}'",
        )

    # Prevent Lead self-approval
    if target.requested_by == current_user.username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Leads cannot approve their own requested response actions. Another active Lead must authorize this action.",
        )

    approver_username = current_user.username
    comment = data.comment if (data and data.comment) else "Authorized in accordance with incident response SOP."
    now = datetime.now(UTC)

    mock_result = await MockInfrastructureService.execute_action(
        session=session,
        action_name=target.action,
        actor=approver_username,
    )

    target.status = "SIMULATED_EXECUTED"
    approval = ActionApproval(
        action_id=target.id,
        decision="APPROVED",
        approver=approver_username,
        comment=comment,
        decided_at=now,
        executed_at=now,
        execution_output=mock_result["execution_output"],
    )
    session.add(approval)

    # Automatically transition incident state to CONTAINED upon containment action execution
    inc_repo = IncidentRepository(session)
    incident = await inc_repo.get_by_id(incident_id)
    if incident and incident.status in ("NEW", "ANALYZING", "INVESTIGATING", "RESPONSE_PLANNING"):
        incident.status = "CONTAINED"
        incident.challenge_nist_phase = "CONTAINMENT_ERADICATION_RECOVERY"
        session.add(incident)

    await session.commit()
    await session.refresh(target)

    await HashChainService.append_event(
        session=session,
        incident_id=incident_id,
        event_type="MOCK_ACTIONS",
        action="APPROVE_AND_EXECUTE",
        actor=approver_username,
        description=f"SIMULATED ACTION — Approved and executed {target.action} by Lead {approver_username}. {mock_result['execution_output']}",
        object_id=str(target.id),
        payload_data={
            "action": target.action,
            "approver": approver_username,
            "decision": "APPROVED",
            "comment": comment,
            "affected_entities": mock_result.get("affected_entities", []),
        },
    )

    try:
        await EventStreamService.broadcast(
            "approval_decided",
            {
                "incident_id": str(incident_id),
                "action_id": str(target.id),
                "decision": "APPROVED",
                "approver": approver_username,
                "status": "SIMULATED_EXECUTED",
            },
        )
    except Exception:
        pass

    return target


@router.post("/{incident_id}/response-actions/{action_id}/reject", response_model=ResponseActionResponse)
async def reject_response_action(
    incident_id: uuid.UUID,
    action_id: uuid.UUID,
    data: ActionDecisionRequest | None = None,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Rejects a proposed response action.
    STRICT RBAC: Only an authenticated SOC/IR Lead may reject. Analysts receive 403 Forbidden.
    """
    await get_incident_for_user(incident_id, session, current_user)
    resp_repo = ResponseRepository(session)
    actions = await resp_repo.get_actions_by_incident(incident_id)
    target = next((a for a in actions if a.id == action_id), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"Response action {action_id} not found")

    if target.status in ("SIMULATED_EXECUTED", "REJECTED"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid approval state transition: action already finalized with status '{target.status}'",
        )

    rejector_username = current_user.username
    comment = data.comment if (data and data.comment) else "Rejected by SOC/IR Lead."
    now = datetime.now(UTC)

    target.status = "REJECTED"
    approval = ActionApproval(
        action_id=target.id,
        decision="REJECTED",
        approver=rejector_username,
        comment=comment,
        decided_at=now,
    )
    session.add(approval)
    await session.commit()
    await session.refresh(target)

    await HashChainService.append_event(
        session=session,
        incident_id=incident_id,
        event_type="REJECTION",
        action="REJECT",
        actor=rejector_username,
        description=f"SOC/IR Lead {rejector_username} rejected proposed action {target.action}. Reason: {comment}",
        object_id=str(target.id),
        payload_data={
            "action": target.action,
            "approver": rejector_username,
            "decision": "REJECTED",
            "comment": comment,
        },
    )

    try:
        await EventStreamService.broadcast(
            "approval_decided",
            {
                "incident_id": str(incident_id),
                "action_id": str(target.id),
                "decision": "REJECTED",
                "approver": rejector_username,
                "status": "REJECTED",
            },
        )
    except Exception:
        pass

    return target


@router.get("/{incident_id}/attack-path", response_model=AttackGraphResponse)
@router.get("/{incident_id}/attack-graph", response_model=AttackGraphResponse)
async def get_incident_attack_path(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    service = AttackGraphService(session)
    try:
        return await service.build_attack_graph(incident_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.post("/{incident_id}/reports", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
async def generate_incident_report_endpoint(
    incident_id: uuid.UUID,
    data: ReportCreate | None = None,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    title = data.title if data else "Incident Response & Regulatory Audit Report"
    report_type = data.report_type if data else "FULL_AUDIT"
    report_version = data.report_version if data else "1.0"
    actor = current_user.username

    try:
        report = await ReportService.generate_incident_report(
            session=session,
            incident_id=incident_id,
            title=title,
            report_type=report_type,
            report_version=report_version,
            actor=actor,
        )

        # Advance incident state to POST_INCIDENT once formal report dossier is generated
        inc_repo = IncidentRepository(session)
        incident = await inc_repo.get_by_id(incident_id)
        if incident and incident.status in ("NEW", "ANALYZING", "INVESTIGATING", "RESPONSE_PLANNING", "CONTAINED"):
            incident.status = "POST_INCIDENT"
            incident.challenge_nist_phase = "POST_INCIDENT_ACTIVITY"
            session.add(incident)
            await session.commit()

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
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.get("/{incident_id}/reports", response_model=list[ReportResponse])
async def list_incident_reports_endpoint(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    await get_incident_for_user(incident_id, session, current_user)
    reports = await ReportService.get_reports_by_incident(session, incident_id)
    return [
        ReportResponse(
            id=r.id,
            incident_id=r.incident_id,
            title=r.title,
            report_type=r.report_type,
            report_version=getattr(r, "report_version", "1.0"),
            file_path=r.file_path,
            sha256=r.sha256,
            generated_by=r.generated_by,
            generated_at=r.generated_at,
            verification_seal=r.verification_seal,
            download_url=f"/api/v1/reports/{r.id}/download",
            created_at=r.created_at,
        )
        for r in reports
    ]


@router.get("/{incident_id}/export/stix")
async def export_incident_stix_bundle(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Exports the incident as a standardized OASIS STIX 2.1 Threat Intelligence JSON bundle."""
    await get_incident_for_user(incident_id, session, current_user)
    from app.services.stix_service import STIXExportService

    try:
        bundle = await STIXExportService.generate_stix_bundle(session, incident_id)
        filename = f"incident-{incident_id}-stix2.1.json"
        return JSONResponse(
            content=bundle,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.get("/{incident_id}/stix-summary")
async def get_incident_stix_summary(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Returns summary metrics of the incident's OASIS STIX 2.1 Threat Intel bundle."""
    await get_incident_for_user(incident_id, session, current_user)
    from app.services.stix_service import STIXExportService

    try:
        return await STIXExportService.get_stix_summary(session, incident_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


