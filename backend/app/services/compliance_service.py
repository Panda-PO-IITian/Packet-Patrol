"""Authoritative compliance assessment service enforcing deterministic GDPR Article 33 rules and 72-hour clock."""

import json
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.compliance import ComplianceAssessment
from app.repositories.compliance_repository import ComplianceRepository
from app.repositories.incident_repository import IncidentRepository
from app.services.hash_chain_service import HashChainService

logger = logging.getLogger(__name__)

MANDATORY_LEGAL_DISCLAIMER = (
    "This is an operational compliance aid, not legal advice. "
    "Final legal and regulatory determinations require authorized organizational/legal review."
)


class ComplianceService:
    DEADLINE_HOURS = 72.0

    @classmethod
    def format_time_remaining(cls, hours_remaining: float | None, is_closed: bool = False) -> str:
        """Format hours remaining into human-readable clock display (e.g., '62h 15m' or 'STOPPED (INCIDENT CLOSED)')."""
        if is_closed:
            return "STOPPED (INCIDENT CLOSED)"
        if hours_remaining is None:
            return "N/A"
        if hours_remaining <= 0.0:
            return "0h 00m (DEADLINE PASSED)"
        total_minutes = int(round(hours_remaining * 60))
        hours = total_minutes // 60
        minutes = total_minutes % 60
        return f"{hours}h {minutes:02d}m"

    @classmethod
    def calculate_gdpr_clock(
        cls,
        awareness_timestamp: datetime,
        is_applicable: bool,
        as_compliance_state: bool = False,
        incident_status: str | None = None,
    ) -> tuple[datetime | None, float | None, str]:
        """
        Calculate deterministic GDPR Article 33 72-hour countdown.
        The backend is authoritative. The frontend only displays this calculation.
        AI is never permitted to calculate or manipulate the deadline.
        """
        if incident_status == "CLOSED":
            default_state = "CONCLUDED (INCIDENT CLOSED)" if as_compliance_state else "STOPPED"
            if awareness_timestamp.tzinfo is None:
                awareness_timestamp = awareness_timestamp.replace(tzinfo=UTC)
            deadline = awareness_timestamp + timedelta(hours=cls.DEADLINE_HOURS)
            return deadline, 0.0, default_state

        if not is_applicable:
            default_state = "NO TRIGGER IDENTIFIED" if as_compliance_state else "NOT_APPLICABLE"
            return None, None, default_state

        if awareness_timestamp.tzinfo is None:
            awareness_timestamp = awareness_timestamp.replace(tzinfo=UTC)

        deadline = awareness_timestamp + timedelta(hours=cls.DEADLINE_HOURS)
        now = datetime.now(UTC)
        diff_seconds = (deadline - now).total_seconds()
        hours_remaining = round(diff_seconds / 3600.0, 2)

        if as_compliance_state:
            # Official Section 9 Compliance States
            if hours_remaining <= 0.0:
                status = "DEADLINE PASSED"
                hours_remaining = 0.0
            elif hours_remaining <= 24.0:
                status = "DEADLINE APPROACHING"
            else:
                status = "ACTION REQUIRED"
        else:
            # Clock Urgency States (backward compatible with Section 3 test suite)
            if hours_remaining <= 0.0:
                status = "BREACHED"
                hours_remaining = 0.0
            elif hours_remaining <= 12.0:
                status = "CRITICAL"
            elif hours_remaining <= 24.0:
                status = "WARNING"
            else:
                status = "ON_TRACK"

        return deadline, hours_remaining, status

    @classmethod
    def to_response_dict(
        cls, ass: ComplianceAssessment, incident_status: str | None = None
    ) -> dict[str, Any]:
        """Convert ComplianceAssessment model instance into comprehensive response dictionary."""
        is_closed = (incident_status == "CLOSED") or (ass.status == "CONCLUDED (INCIDENT CLOSED)")
        deadline, hours_rem, clk_status = cls.calculate_gdpr_clock(
            ass.awareness_timestamp,
            ass.requires_notification,
            as_compliance_state=False,
            incident_status="CLOSED" if is_closed else None,
        )
        _, _, comp_state = cls.calculate_gdpr_clock(
            ass.awareness_timestamp,
            ass.requires_notification,
            as_compliance_state=True,
            incident_status="CLOSED" if is_closed else None,
        )

        effective_status = comp_state
        if is_closed:
            effective_status = "CONCLUDED (INCIDENT CLOSED)"
        elif not ass.requires_notification:
            if ass.status in ["POTENTIAL NOTIFICATION", "NOT ASSESSED"]:
                effective_status = ass.status
            else:
                effective_status = "NO TRIGGER IDENTIFIED"

        req_action = getattr(ass, "required_action", None)
        if is_closed:
            req_action = "Incident closed. Regulatory audit dossier preserved and 72-hour statutory clock concluded."

        return {
            "id": ass.id,
            "incident_id": ass.incident_id,
            "framework": ass.framework,
            "jurisdiction": getattr(ass, "jurisdiction", "EU_GDPR"),
            "organization_role": getattr(ass, "organization_role", "CONTROLLER"),
            "personal_data_involvement": getattr(ass, "personal_data_involvement", False),
            "breach_confirmation": getattr(ass, "breach_confirmation", False),
            "risk_to_individuals": getattr(ass, "risk_to_individuals", "LOW"),
            "requires_notification": ass.requires_notification,
            "rationale": ass.rationale,
            "awareness_timestamp": ass.awareness_timestamp,
            "deadline_timestamp": deadline or ass.deadline_timestamp,
            "regulatory_authority": ass.regulatory_authority,
            "status": effective_status,
            "clock_status": clk_status,
            "clock_hours_remaining": 0.0 if is_closed else hours_rem,
            "time_remaining_formatted": cls.format_time_remaining(hours_rem, is_closed=is_closed),
            "required_action": req_action,
            "review_status": getattr(ass, "review_status", "PENDING_REVIEW"),
            "notes": getattr(ass, "notes", None),
            "reviewer": getattr(ass, "reviewer", None),
            "legal_disclaimer": ass.legal_disclaimer or MANDATORY_LEGAL_DISCLAIMER,
            "created_at": ass.created_at,
            "updated_at": ass.updated_at,
        }

    @classmethod
    def evaluate_compliance_state(
        cls,
        personal_data_involvement: bool,
        breach_confirmation: bool,
        risk_to_individuals: str,
        awareness_timestamp: datetime,
    ) -> tuple[bool, str, str, str]:
        """
        Deterministic GDPR Article 33 trigger evaluation.
        Do not assume every incident requires notification.

        Returns: (requires_notification, status, required_action, rationale)
        """
        norm_risk = risk_to_individuals.strip().upper()

        if not personal_data_involvement:
            return (
                False,
                "NO TRIGGER IDENTIFIED",
                "Document internal assessment: Telemetry confirms no personal data is involved in this security event.",
                "No personal data involved; GDPR Article 33 statutory supervisory notification is not triggered.",
            )

        if not breach_confirmation:
            return (
                False,
                "POTENTIAL NOTIFICATION",
                "Maintain active forensic monitoring: Personal data indicators detected, but security breach is unconfirmed.",
                "Personal data involvement identified, but breach is not yet confirmed. Active monitoring maintained.",
            )

        # Both personal data involvement and breach are confirmed
        if norm_risk in ["UNLIKELY", "LOW"]:
            return (
                False,
                "NO TRIGGER IDENTIFIED",
                "Record evaluation in Article 33(5) internal breach register; no supervisory notification required.",
                f"Personal data breach confirmed, but risk to rights and freedoms of individuals is assessed as {norm_risk}. Formal supervisory notification not triggered.",
            )

        # High or Medium risk requires notification within 72 hours
        requires_notification = True
        deadline = awareness_timestamp + timedelta(hours=cls.DEADLINE_HOURS)
        now = datetime.now(UTC)
        diff_hours = (deadline - now).total_seconds() / 3600.0

        if diff_hours <= 0.0:
            status = "DEADLINE PASSED"
            required_action = (
                "EMERGENCY: Statutory 72-hour notification deadline has expired. "
                "Submit notification dossier immediately to Data Protection Commission (DPC) "
                "with documented justification for delay pursuant to GDPR Article 33(4)."
            )
        elif diff_hours <= 24.0:
            status = "DEADLINE APPROACHING"
            required_action = (
                "URGENT: Less than 24 hours remain on the statutory 72-hour clock. "
                "Finalize Article 33 notification dossier and submit to Data Protection Commission (DPC)."
            )
        else:
            status = "ACTION REQUIRED"
            required_action = (
                "Prepare supervisory notification dossier, quantify affected data subjects, "
                "and coordinate formal filing with Data Protection Officer (DPO) and Legal Counsel."
            )

        rationale = (
            f"GDPR Article 33 notification triggered: confirmed personal data breach with {norm_risk} "
            f"risk to rights and freedoms of natural persons. Mandatory 72-hour statutory deadline running."
        )

        return requires_notification, status, required_action, rationale

    @classmethod
    async def assess_incident(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        awareness_timestamp: datetime | None = None,
        jurisdiction: str = "EU_GDPR",
        organization_role: str = "CONTROLLER",
        personal_data_involvement: bool | None = None,
        breach_confirmation: bool | None = None,
        risk_to_individuals: str | None = None,
        notes: str | None = None,
        reviewer: str = "c_harris",
        actor: str = "c_harris",
        incident_type: str | None = None,
        severity: str | None = None,
        high_risk_data_subject: bool | None = None,
        record_timeline: bool = True,
        **kwargs: Any,
    ) -> ComplianceAssessment:
        """
        Execute an authoritative compliance evaluation for an incident.
        Stores assessment, calculates 72-hour deadline, and appends to hash chain timeline.
        """
        inc_repo = IncidentRepository(session)
        incident = await inc_repo.get_by_id(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found.")

        # Resolve incident attributes
        effective_type = incident_type or incident.incident_type
        effective_severity = severity or incident.severity

        # Deduce personal data and breach parameters if not explicitly provided
        if personal_data_involvement is None:
            if (
                high_risk_data_subject
                or effective_severity in ["HIGH", "CRITICAL"]
                or effective_type in ["CREDENTIAL_COMPROMISE", "DATA_EXPOSURE", "DATA_EXFILTRATION"]
            ):
                personal_data_involvement = True
                breach_confirmation = True if breach_confirmation is None else breach_confirmation
                risk_to_individuals = risk_to_individuals or (
                    "HIGH" if effective_severity in ["HIGH", "CRITICAL"] else "MEDIUM"
                )
            else:
                personal_data_involvement = False
                breach_confirmation = False if breach_confirmation is None else breach_confirmation
                risk_to_individuals = risk_to_individuals or "LOW"

        if breach_confirmation is None:
            breach_confirmation = personal_data_involvement

        if risk_to_individuals is None:
            risk_to_individuals = "HIGH" if personal_data_involvement else "LOW"

        # Authoritative awareness timestamp: prefer provided, fallback to incident's awareness timestamp
        effective_awareness = (
            awareness_timestamp or incident.awareness_timestamp or datetime.now(UTC)
        )
        if effective_awareness.tzinfo is None:
            effective_awareness = effective_awareness.replace(tzinfo=UTC)

        # Deterministic evaluation
        requires_notification, status, required_action, rationale = cls.evaluate_compliance_state(
            personal_data_involvement=personal_data_involvement,
            breach_confirmation=breach_confirmation,
            risk_to_individuals=risk_to_individuals,
            awareness_timestamp=effective_awareness,
        )

        deadline = (
            effective_awareness + timedelta(hours=cls.DEADLINE_HOURS)
            if requires_notification
            else None
        )

        comp_repo = ComplianceRepository(session)
        existing = await comp_repo.get_latest_assessment(incident_id)

        if existing:
            assessment = existing
            assessment.framework = "GDPR_ARTICLE_33"
            assessment.jurisdiction = jurisdiction
            assessment.organization_role = organization_role
            assessment.personal_data_involvement = personal_data_involvement
            assessment.breach_confirmation = breach_confirmation
            assessment.risk_to_individuals = risk_to_individuals
            assessment.requires_notification = requires_notification
            assessment.rationale = rationale
            assessment.awareness_timestamp = effective_awareness
            assessment.deadline_timestamp = deadline
            assessment.status = status
            assessment.required_action = required_action
            assessment.notes = notes
            assessment.reviewer = reviewer
            assessment.legal_disclaimer = MANDATORY_LEGAL_DISCLAIMER
            saved = await comp_repo.update_assessment(assessment)
        else:
            assessment = ComplianceAssessment(
                incident_id=incident_id,
                framework="GDPR_ARTICLE_33",
                jurisdiction=jurisdiction,
                organization_role=organization_role,
                personal_data_involvement=personal_data_involvement,
                breach_confirmation=breach_confirmation,
                risk_to_individuals=risk_to_individuals,
                requires_notification=requires_notification,
                rationale=rationale,
                awareness_timestamp=effective_awareness,
                deadline_timestamp=deadline,
                regulatory_authority="Data Protection Commission (DPC)",
                status=status,
                required_action=required_action,
                review_status="PENDING_REVIEW",
                notes=notes,
                reviewer=reviewer,
                legal_disclaimer=MANDATORY_LEGAL_DISCLAIMER,
            )
            saved = await comp_repo.add_assessment(assessment)

        # Append compliance assessment event to tamper-evident hash chain
        if deadline and record_timeline:
            await HashChainService.record_compliance(
                session=session,
                incident_id=incident_id,
                framework="GDPR_ARTICLE_33",
                deadline=deadline,
                requires_notification=requires_notification,
                actor=actor,
            )

        return saved

    @classmethod
    async def update_awareness_timestamp(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        new_awareness_timestamp: datetime,
        reason: str,
        actor: str = "c_harris",
    ) -> ComplianceAssessment:
        """
        Explicit analyst action to modify the incident awareness timestamp.
        Enforces audit trail: records old value, new value, actor, timestamp,
        creates an AuditLog entry, appends to hash chain timeline, and recalculates 72h deadline.
        """
        if not reason or not reason.strip():
            raise ValueError(
                "Reason for modifying awareness timestamp is mandatory for regulatory audit compliance."
            )

        inc_repo = IncidentRepository(session)
        incident = await inc_repo.get_by_id(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found.")

        if new_awareness_timestamp.tzinfo is None:
            new_awareness_timestamp = new_awareness_timestamp.replace(tzinfo=UTC)

        old_awareness_timestamp = incident.awareness_timestamp
        incident.awareness_timestamp = new_awareness_timestamp

        # Retrieve compliance assessment(s)
        comp_repo = ComplianceRepository(session)
        assessments = await comp_repo.get_assessments_by_incident(incident_id)

        target_assessment: ComplianceAssessment | None = None

        if assessments:
            for ass in assessments:
                ass.awareness_timestamp = new_awareness_timestamp
                if ass.requires_notification:
                    # Recalculate deadline and state
                    ass.deadline_timestamp = new_awareness_timestamp + timedelta(
                        hours=cls.DEADLINE_HOURS
                    )
                    now = datetime.now(UTC)
                    diff_hours = (ass.deadline_timestamp - now).total_seconds() / 3600.0

                    if diff_hours <= 0.0:
                        ass.status = "DEADLINE PASSED"
                        ass.required_action = (
                            "EMERGENCY: Statutory 72-hour notification deadline has expired. "
                            "Submit notification dossier immediately to Data Protection Commission (DPC) "
                            "with documented justification for delay pursuant to GDPR Article 33(4)."
                        )
                    elif diff_hours <= 24.0:
                        ass.status = "DEADLINE APPROACHING"
                        ass.required_action = (
                            "URGENT: Less than 24 hours remain on the statutory 72-hour clock. "
                            "Finalize Article 33 notification dossier and submit to Data Protection Commission (DPC)."
                        )
                    else:
                        ass.status = "ACTION REQUIRED"
                        ass.required_action = (
                            "Prepare supervisory notification dossier, quantify affected data subjects, "
                            "and coordinate formal filing with Data Protection Officer (DPO) and Legal Counsel."
                        )
                await comp_repo.update_assessment(ass)
                target_assessment = ass
        else:
            # Create baseline assessment if none existed
            target_assessment = await cls.assess_incident(
                session=session,
                incident_id=incident_id,
                awareness_timestamp=new_awareness_timestamp,
                actor=actor,
            )

        now_utc = datetime.now(UTC)

        # 1. Create system-wide AuditLog record
        audit_entry = AuditLog(
            id=uuid.uuid4(),
            entity_type="INCIDENT",
            entity_id=str(incident_id),
            action="UPDATE_AWARENESS_TIMESTAMP",
            performed_by=actor,
            details=json.dumps(
                {
                    "old_value": old_awareness_timestamp.isoformat()
                    if old_awareness_timestamp
                    else None,
                    "new_value": new_awareness_timestamp.isoformat(),
                    "reason": reason,
                    "actor": actor,
                    "timestamp": now_utc.isoformat(),
                }
            ),
            timestamp=now_utc,
        )
        session.add(audit_entry)

        # 2. Append cryptographic timeline event to hash chain
        await HashChainService.append_event(
            session=session,
            incident_id=incident_id,
            event_type="COMPLIANCE",
            actor=actor,
            action="UPDATE_AWARENESS_TIMESTAMP",
            description=(
                f"Awareness timestamp updated from {old_awareness_timestamp.isoformat() if old_awareness_timestamp else 'None'} "
                f"to {new_awareness_timestamp.isoformat()} by {actor}. Reason: {reason}"
            ),
            payload_data={
                "old_value": old_awareness_timestamp.isoformat()
                if old_awareness_timestamp
                else None,
                "new_value": new_awareness_timestamp.isoformat(),
                "reason": reason,
                "actor": actor,
                "timestamp": now_utc.isoformat(),
            },
        )

        await session.commit()
        await session.refresh(target_assessment)
        return target_assessment

    @classmethod
    async def update_review_status(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        review_status: str,
        notes: str | None = None,
        reviewer: str | None = None,
        actor: str = "c_harris",
    ) -> ComplianceAssessment:
        """Update review status (PENDING_REVIEW, IN_REVIEW, COMPLETED) with audit event."""
        comp_repo = ComplianceRepository(session)
        assessment = await comp_repo.get_latest_assessment(incident_id)
        if not assessment:
            raise ValueError(f"No compliance assessment found for incident {incident_id}.")

        assessment.review_status = review_status.strip().upper()
        if notes is not None:
            assessment.notes = notes
        if reviewer is not None:
            assessment.reviewer = reviewer

        updated = await comp_repo.update_assessment(assessment)

        # Audit event
        now_utc = datetime.now(UTC)
        audit_entry = AuditLog(
            id=uuid.uuid4(),
            entity_type="COMPLIANCE",
            entity_id=str(assessment.id),
            action="UPDATE_REVIEW_STATUS",
            performed_by=reviewer or actor,
            details=json.dumps(
                {
                    "review_status": assessment.review_status,
                    "notes": notes,
                    "reviewer": reviewer,
                    "actor": actor,
                    "timestamp": now_utc.isoformat(),
                }
            ),
            timestamp=now_utc,
        )
        session.add(audit_entry)
        await session.commit()
        await session.refresh(updated)
        return updated
