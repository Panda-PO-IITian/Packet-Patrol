"""Service for Incident lifecycle, input parsing/sanitization, and state transitions."""

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.incident import Incident
from app.models.user import User
from app.repositories.incident_repository import IncidentRepository
from app.schemas.incident import IncidentCreate, IncidentStatus, IncidentUpdate, NISTPhase
from app.services.hash_chain_service import HashChainService
from app.services.severity_engine import SeverityEngine


class IncidentService:
    def __init__(self, session: AsyncSession):
        self.session = session
        self.repo = IncidentRepository(session)

    @staticmethod
    def sanitize_string(text: str) -> str:
        if not text:
            return ""
        cleaned = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "", text)
        return cleaned.strip()

    @classmethod
    def parse_raw_input(
        cls, raw_input: str | dict[str, Any] | list[Any]
    ) -> tuple[str, str, str, str, str]:
        parsed_data = None
        is_json = False

        if isinstance(raw_input, (dict, list)):
            parsed_data = raw_input
            is_json = True
        elif isinstance(raw_input, str):
            clean_str = cls.sanitize_string(raw_input)
            try:
                parsed_data = json.loads(clean_str)
                is_json = True
            except (json.JSONDecodeError, TypeError):
                parsed_data = clean_str
                is_json = False

        if is_json:
            normalized_raw = json.dumps(parsed_data, default=str)
            if isinstance(parsed_data, list):
                count = len(parsed_data)
                sample_types = {
                    e.get("event_type", "SECURITY_EVENT")
                    for e in parsed_data
                    if isinstance(e, dict)
                }
                ips = {
                    e.get("source_ip")
                    for e in parsed_data
                    if isinstance(e, dict) and e.get("source_ip")
                }
                title = f"SIEM Alert Batch: {count} events ({', '.join(list(sample_types)[:2])})"
                desc = (
                    f"Aggregated ingestion of {count} SIEM security events. "
                    f"Observed event types: {', '.join(sample_types) or 'Unknown'}. "
                    f"Distinct source IPs: {', '.join(ips) or 'N/A'}."
                )
                incident_type = list(sample_types)[0] if sample_types else "SIEM_BATCH"
                severity = (
                    "HIGH"
                    if count > 5 or any("UNAUTHORIZED" in t or "BRUTE" in t for t in sample_types)
                    else "MEDIUM"
                )
                return title, desc, incident_type, normalized_raw, severity
            elif isinstance(parsed_data, dict):
                event_type = parsed_data.get("event_type", "SECURITY_INCIDENT")
                src_ip = parsed_data.get("source_ip", "Unknown IP")
                target = parsed_data.get(
                    "target_resource", parsed_data.get("asset", "Unknown Target")
                )
                details = parsed_data.get("details", parsed_data.get("description", ""))
                title = f"{event_type.replace('_', ' ').title()} on {target}"
                desc = f"SIEM alert detected: {event_type} from {src_ip} targeting {target}. Details: {details}"
                severity = parsed_data.get("severity", "MEDIUM").upper()
                if severity not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
                    severity = "MEDIUM"
                return title, desc, event_type, normalized_raw, severity

        clean_text = cls.sanitize_string(str(raw_input))
        lines = [line.strip() for line in clean_text.splitlines() if line.strip()]
        title = lines[0][:100] if lines else "Security Incident Intake"
        desc = clean_text[:2000] if clean_text else "Analyst-reported incident"

        lower = clean_text.lower()
        if "ransom" in lower or "encrypt" in lower:
            inc_type = "RANSOMWARE"
            severity = "CRITICAL"
        elif "credential" in lower or "password" in lower or "brute" in lower:
            inc_type = "CREDENTIAL_COMPROMISE"
            severity = "HIGH"
        elif "transfer" in lower or "wire" in lower or "fraud" in lower:
            inc_type = "SUSPICIOUS_TRANSACTION"
            severity = "HIGH"
        else:
            inc_type = "GENERAL_SECURITY_INCIDENT"
            severity = "MEDIUM"

        return title, desc, inc_type, clean_text, severity

    async def create_incident(self, data: IncidentCreate, creator: str = "SYSTEM", *, recorded_at: datetime | None = None) -> Incident:
        creator_normalized = creator
        if creator_normalized == "c_harris":
            creator_normalized = "claire.harris"
        elif creator_normalized == "m_vance":
            creator_normalized = "marcus.vance"

        owner_username = data.owner or creator_normalized
        if owner_username == "c_harris":
            owner_username = "claire.harris"
        elif owner_username == "m_vance":
            owner_username = "marcus.vance"

        assigned_user_id = None
        if owner_username:
            stmt = select(User).where(User.username == owner_username)
            u_res = await self.session.execute(stmt)
            u_obj = u_res.scalar_one_or_none()
            if u_obj:
                assigned_user_id = u_obj.id
                owner_username = u_obj.username

        gen_title, gen_desc, gen_type, normalized_raw, gen_sev = self.parse_raw_input(
            data.raw_input
        )
        title = self.sanitize_string(data.title) if data.title else gen_title
        description = self.sanitize_string(data.description) if data.description else gen_desc
        incident_type = data.incident_type if data.incident_type != "SECURITY_EVENT" else gen_type

        # Assess severity via automated explainable engine
        assessment = SeverityEngine.assess(
            raw_input=normalized_raw,
            title=title,
            description=description,
            incident_type=incident_type,
            initial_severity=data.severity.value if data.severity else None,
        )
        severity = data.severity.value if data.severity else assessment.severity

        awareness = data.awareness_timestamp or datetime.now(UTC)
        if awareness.tzinfo is None:
            awareness = awareness.replace(tzinfo=UTC)

        incident = Incident(
            title=title,
            description=description,
            raw_input=normalized_raw,
            incident_type=incident_type,
            severity=severity,
            status=IncidentStatus.NEW.value,
            challenge_nist_phase=NISTPhase.DETECTION_AND_ANALYSIS.value,
            awareness_timestamp=awareness,
            owner=owner_username,
            assigned_user_id=assigned_user_id,
            scenario_key=getattr(data, "scenario_key", None),
            is_archived=False,
            severity_score=assessment.score,
            severity_confidence=assessment.confidence,
            severity_factors=json.dumps(assessment.factors),
            severity_rationale=assessment.rationale,
            severity_assessed_at=assessment.assessed_at,
            severity_assessment_version=assessment.version,
        )
        if recorded_at is not None:
            incident.created_at = incident.updated_at = recorded_at
        created = await self.repo.create(incident)

        await HashChainService.append_event(
            session=self.session,
            incident_id=created.id,
            event_type="INTAKE",
            actor=creator_normalized,
            description=f"Incident '{created.title}' ingested into PacketPatrol SOC by {creator_normalized}. Initial status: NEW.",
            payload_data={
                "title": created.title,
                "incident_type": created.incident_type,
                "severity": created.severity,
                "severity_score": created.severity_score,
                "awareness_timestamp": created.awareness_timestamp.isoformat(),
                "owner": created.owner,
            },
            event_timestamp=created.created_at,
        )

        # Initialize deterministic baseline GDPR Article 33 compliance assessment and 72-hour clock
        from app.services.compliance_service import ComplianceService
        await ComplianceService.assess_incident(
            session=self.session,
            incident_id=created.id,
            awareness_timestamp=created.awareness_timestamp,
            incident_type=created.incident_type,
            severity=created.severity,
            record_timeline=False,  # Keep genesis INTAKE event clean as sequence 1
        )

        return created

    async def get_incident(self, incident_id: uuid.UUID) -> Incident | None:
        return await self.repo.get_by_id(incident_id)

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
        return await self.repo.list_incidents(
            skip=skip,
            limit=limit,
            status=status,
            severity=severity,
            incident_type=incident_type,
            owner=owner,
            assigned_user_id=assigned_user_id,
            is_archived=is_archived,
            case_view=case_view,
            analyst_workspace_user=analyst_workspace_user,
        )

    async def get_metrics(
        self,
        owner: str | None = None,
        assigned_user_id: uuid.UUID | None = None,
        analyst_workspace_user: tuple[str, uuid.UUID | None] | None = None,
    ) -> dict[str, int]:
        return await self.repo.get_metrics(
            owner=owner,
            assigned_user_id=assigned_user_id,
            analyst_workspace_user=analyst_workspace_user,
        )

    async def archive_incident(
        self,
        incident_id: uuid.UUID,
        actor: str = "SYSTEM",
        reason_category: str | None = None,
        reason_detail: str | None = None,
    ) -> Incident | None:
        incident = await self.repo.get_by_id(incident_id)
        if not incident:
            return None
        incident.is_archived = True
        incident.archived_at = datetime.now(UTC)
        incident.archived_by = actor
        incident.archive_reason = reason_category
        incident.archive_reason_detail = reason_detail
        updated = await self.repo.update(incident)

        event_desc = f"Incident '{incident.title}' archived by {actor}."
        if reason_category:
            event_desc += f" Reason: {reason_category}"
            if reason_detail:
                event_desc += f" ({reason_detail})"

        await HashChainService.append_event(
            session=self.session,
            incident_id=incident.id,
            event_type="ARCHIVE",
            actor=actor,
            description=event_desc,
            payload_data={
                "is_archived": True,
                "archived_at": incident.archived_at.isoformat() if incident.archived_at else None,
                "archived_by": incident.archived_by,
                "archive_reason": incident.archive_reason,
                "archive_reason_detail": incident.archive_reason_detail,
            },
        )
        return updated

    async def unarchive_incident(
        self,
        incident_id: uuid.UUID,
        actor: str = "SYSTEM",
    ) -> Incident | None:
        incident = await self.repo.get_by_id(incident_id)
        if not incident:
            return None
        incident.is_archived = False
        incident.archived_at = None
        incident.archived_by = None
        incident.archive_reason = None
        incident.archive_reason_detail = None
        updated = await self.repo.update(incident)

        await HashChainService.append_event(
            session=self.session,
            incident_id=incident.id,
            event_type="UNARCHIVE",
            actor=actor,
            description=f"Incident '{incident.title}' unarchived and restored to active workspace by {actor}.",
            payload_data={
                "is_archived": False,
            },
        )
        return updated

    async def update_incident(
        self,
        incident_id: uuid.UUID,
        update_data: IncidentUpdate,
        actor: str = "SYSTEM",
    ) -> Incident | None:
        incident = await self.repo.get_by_id(incident_id)
        if not incident:
            return None

        changes = {}
        if update_data.title is not None:
            incident.title = self.sanitize_string(update_data.title)
            changes["title"] = incident.title
        if update_data.description is not None:
            incident.description = self.sanitize_string(update_data.description)
            changes["description"] = incident.description
        if update_data.status is not None:
            incident.status = update_data.status.value
            changes["status"] = incident.status
            if incident.status == "CLOSED":
                incident.challenge_nist_phase = NISTPhase.POST_INCIDENT_ACTIVITY.value
                changes["challenge_nist_phase"] = incident.challenge_nist_phase
                from app.repositories.compliance_repository import ComplianceRepository
                comp_repo = ComplianceRepository(self.session)
                assessments = await comp_repo.get_assessments_by_incident(incident_id)
                for ass in assessments:
                    ass.status = "CONCLUDED (INCIDENT CLOSED)"
                    ass.required_action = "Incident closed. Regulatory audit dossier preserved and 72-hour statutory clock concluded."
                    await comp_repo.update_assessment(ass)
            else:
                from app.repositories.compliance_repository import ComplianceRepository
                from app.services.compliance_service import ComplianceService
                comp_repo = ComplianceRepository(self.session)
                assessments = await comp_repo.get_assessments_by_incident(incident_id)
                for ass in assessments:
                    if ass.status == "CONCLUDED (INCIDENT CLOSED)":
                        _, _, st = ComplianceService.calculate_gdpr_clock(ass.awareness_timestamp, ass.requires_notification, as_compliance_state=True)
                        ass.status = st
                        await comp_repo.update_assessment(ass)
        if update_data.severity is not None:
            incident.severity = update_data.severity.value
            changes["severity"] = incident.severity
        if update_data.challenge_nist_phase is not None:
            incident.challenge_nist_phase = update_data.challenge_nist_phase.value
            changes["challenge_nist_phase"] = incident.challenge_nist_phase
        if update_data.owner is not None and update_data.owner != incident.owner:
            new_owner = update_data.owner
            if new_owner == "c_harris":
                new_owner = "claire.harris"
            elif new_owner == "m_vance":
                new_owner = "marcus.vance"
            stmt = select(User).where(User.username == new_owner)
            u_res = await self.session.execute(stmt)
            u_obj = u_res.scalar_one_or_none()
            incident.owner = u_obj.username if u_obj else new_owner
            incident.assigned_user_id = u_obj.id if u_obj else None
            changes["owner"] = incident.owner
            if incident.assigned_user_id:
                changes["assigned_user_id"] = str(incident.assigned_user_id)

        updated = await self.repo.update(incident)
        if changes:
            await HashChainService.append_event(
                session=self.session,
                incident_id=incident.id,
                event_type="INCIDENT_UPDATED",
                actor=actor,
                description=f"Incident attributes updated by {actor}: {', '.join(changes.keys())}",
                payload_data=changes,
            )
        return updated


def is_demo_incident(incident: Incident | None) -> bool:
    """
    Determines whether an incident represents a simulated demo/seed scenario
    that should be processed deterministically without external API calls.
    """
    if not incident:
        return False
    title_upper = (incident.title or "").upper()
    raw_lower = (incident.raw_input or "").lower()
    owner_lower = (incident.owner or "").lower()
    desc_upper = (incident.description or "").upper()

    if "POTENTIAL CREDENTIAL COMPROMISE" in title_upper or "DEMO" in title_upper:
        return True
    if "chris harris" in owner_lower or "demo" in owner_lower:
        return True
    if "SYNTHETIC ATTACK SEQUENCE" in desc_upper or "[DEMO" in desc_upper:
        return True
    if "09:02 multiple failed login attempts" in raw_lower:
        return True
    if "svc_db_replication" in raw_lower:
        return True
    if "mock_bank_accounts" in raw_lower or "customer_records" in raw_lower:
        return True
    if "198.51.100." in raw_lower or "192.0.2." in raw_lower:
        return True
    if "ws-fin-02" in raw_lower:
        return True
    if "payment-gateway-01" in raw_lower:
        return True
    return False
