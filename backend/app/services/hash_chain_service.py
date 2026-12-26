"""Cryptographic tamper-evident hash chain service for timeline integrity."""

import asyncio
import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.incident import IncidentEvent
from app.repositories.incident_repository import IncidentRepository

logger = logging.getLogger(__name__)


class HashChainService:
    GENESIS_PREV_HASH: str = "0" * 64

    # Concurrency control: isolated async lock per incident ID to prevent race conditions
    _locks: dict[uuid.UUID, asyncio.Lock] = {}

    @classmethod
    def _get_lock(cls, incident_id: uuid.UUID) -> asyncio.Lock:
        if incident_id not in cls._locks:
            cls._locks[incident_id] = asyncio.Lock()
        return cls._locks[incident_id]

    @staticmethod
    def create_canonical_payload(payload: dict[str, Any]) -> str:
        """Deterministically format JSON payload with sorted keys and no extraneous whitespace."""
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)

    @staticmethod
    def compute_sha256(data: str | bytes) -> str:
        """Calculate standard SHA-256 hexadecimal digest."""
        if isinstance(data, str):
            data = data.encode("utf-8")
        return hashlib.sha256(data).hexdigest()

    @classmethod
    def compute_event_hash(cls, previous_hash: str, canonical_payload: str) -> str:
        """
        Hash composition: SHA-256(previous_hash + canonical_payload).
        Guarantees cryptographic chaining and immutability.
        """
        combined = f"{previous_hash}{canonical_payload}"
        return hashlib.sha256(combined.encode("utf-8")).hexdigest()

    @classmethod
    async def append_event(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        event_type: str,
        description: str,
        payload_data: dict[str, Any] | None = None,
        event_timestamp: datetime | None = None,
        actor: str = "SYSTEM",
        action: str = "",
        object_id: str | None = None,
    ) -> IncidentEvent:
        """
        Append an event to the incident timeline with unbroken cryptographic linkage.
        Thread-safe and concurrency-protected against sequence collisions.
        """
        lock = cls._get_lock(incident_id)
        async with lock:
            repo = IncidentRepository(session)
            latest_event = await repo.get_latest_event(incident_id)

            if latest_event is None:
                sequence_number = 1
                previous_hash = cls.GENESIS_PREV_HASH
            else:
                sequence_number = latest_event.sequence_number + 1
                previous_hash = latest_event.current_hash

            ts = event_timestamp or datetime.now(UTC)
            ev_id = uuid.uuid4()
            act_str = action or event_type

            # Canonical data dictionary with all locked schema fields
            canonical_data_dict = {
                "action": act_str,
                "actor": actor,
                "data": payload_data or {},
                "description": description,
                "event_id": str(ev_id),
                "event_type": event_type,
                "incident_id": str(incident_id),
                "object_id": str(object_id) if object_id else str(incident_id),
                "sequence_number": sequence_number,
                "timestamp": ts.isoformat(),
            }

            canonical_payload = cls.create_canonical_payload(canonical_data_dict)
            current_hash = cls.compute_event_hash(previous_hash, canonical_payload)

            event = IncidentEvent(
                id=ev_id,
                incident_id=incident_id,
                sequence_number=sequence_number,
                event_timestamp=ts,
                actor=actor,
                event_type=event_type,
                action=act_str,
                object_id=str(object_id) if object_id else None,
                description=description,
                canonical_payload=canonical_payload,
                previous_hash=previous_hash,
                current_hash=current_hash,
            )

            saved = await repo.add_event(event)
            try:
                from app.services.event_stream_service import EventStreamService
                await EventStreamService.broadcast(
                    "chain_event",
                    {
                        "incident_id": str(incident_id),
                        "sequence_number": sequence_number,
                        "event_type": event_type,
                        "actor": actor,
                        "description": description,
                        "current_hash": current_hash,
                    },
                )
            except Exception:
                pass
            return saved

    @classmethod
    def verify_chain(cls, events: list[IncidentEvent]) -> dict[str, Any]:
        """
        Verify cryptographic integrity of an incident's event timeline.
        Validates:
        1. Sequence numbers are consecutive starting from 1.
        2. First event has genesis previous_hash.
        3. Each subsequent event points to the exact current_hash of the previous event.
        4. Re-computed hash matches stored current_hash.

        Returns result: 'VALID' or 'INTEGRITY CHECK FAILED'.
        """
        if not events:
            return {
                "valid": True,
                "result": "VALID",
                "total_events": 0,
                "broken_at_sequence": None,
                "message": "No timeline events recorded yet. Integrity intact.",
            }

        sorted_events = sorted(events, key=lambda e: e.sequence_number)

        for idx, event in enumerate(sorted_events):
            expected_seq = idx + 1
            if event.sequence_number != expected_seq:
                return {
                    "valid": False,
                    "result": "INTEGRITY CHECK FAILED",
                    "total_events": len(events),
                    "broken_at_sequence": event.sequence_number,
                    "message": f"Sequence discontinuity: expected sequence {expected_seq}, found {event.sequence_number}",
                }

            if idx == 0:
                if event.previous_hash != cls.GENESIS_PREV_HASH:
                    return {
                        "valid": False,
                        "result": "INTEGRITY CHECK FAILED",
                        "total_events": len(events),
                        "broken_at_sequence": 1,
                        "message": f"Invalid genesis previous_hash: expected {cls.GENESIS_PREV_HASH}, found {event.previous_hash}",
                    }
            else:
                prev_event = sorted_events[idx - 1]
                if event.previous_hash != prev_event.current_hash:
                    return {
                        "valid": False,
                        "result": "INTEGRITY CHECK FAILED",
                        "total_events": len(events),
                        "broken_at_sequence": event.sequence_number,
                        "message": f"Broken chain at sequence {event.sequence_number}: previous_hash does not match sequence {prev_event.sequence_number} current_hash",
                    }

            # Recalculate hash over (previous_hash + canonical_payload)
            expected_hash = cls.compute_event_hash(event.previous_hash, event.canonical_payload)
            if event.current_hash != expected_hash:
                return {
                    "valid": False,
                    "result": "INTEGRITY CHECK FAILED",
                    "total_events": len(events),
                    "broken_at_sequence": event.sequence_number,
                    "message": f"Tampered payload detected at sequence {event.sequence_number}: stored hash {event.current_hash} does not match computed hash {expected_hash}",
                }

        return {
            "valid": True,
            "result": "VALID",
            "total_events": len(events),
            "broken_at_sequence": None,
            "message": f"Cryptographic integrity verified: all {len(events)} timeline events chained with valid SHA-256 hashes.",
        }

    # --------------------------------------------------------------------------
    # Lifecycle Recording Helpers for All 11 Timeline Event Categories
    # --------------------------------------------------------------------------

    @classmethod
    async def record_incident_created(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        title: str,
        incident_type: str,
        severity: str,
        actor: str = "SOC_ANALYST",
    ) -> IncidentEvent:
        """1. Record incident creation."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="INCIDENT_CREATED",
            actor=actor,
            action="CREATE_INCIDENT",
            description=f"Incident '{title}' ({incident_type}, {severity}) created in PacketPatrol command center.",
            payload_data={"title": title, "incident_type": incident_type, "severity": severity},
        )

    @classmethod
    async def record_analysis(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        summary: str,
        confidence: str,
        actor: str = "AI_ORCHESTRATOR",
    ) -> IncidentEvent:
        """2. Record analysis (AI Triage)."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="ANALYSIS",
            actor=actor,
            action="AI_TRIAGE",
            description=f"Automated AI triage completed with {confidence} confidence.",
            payload_data={"summary": summary, "confidence": confidence},
        )

    @classmethod
    async def record_findings(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        findings_count: int,
        techniques_count: int,
        actor: str = "INVESTIGATION_SERVICE",
    ) -> IncidentEvent:
        """3. Record investigation findings."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="FINDINGS",
            actor=actor,
            action="RECORD_FINDINGS",
            description=f"Investigation concluded: {findings_count} findings recorded, {techniques_count} ATT&CK techniques correlated.",
            payload_data={"findings_count": findings_count, "techniques_count": techniques_count},
        )

    @classmethod
    async def record_evidence(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        evidence_id: uuid.UUID,
        filename: str,
        sha256: str,
        size: int,
        actor: str = "c_harris",
    ) -> IncidentEvent:
        """4. Record evidence upload."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="EVIDENCE",
            actor=actor,
            action="UPLOAD_EVIDENCE",
            object_id=str(evidence_id),
            description=f"Forensic evidence '{filename}' uploaded ({size} bytes, SHA-256: {sha256[:16]}...).",
            payload_data={
                "evidence_id": str(evidence_id),
                "filename": filename,
                "sha256": sha256,
                "size": size,
            },
        )

    @classmethod
    async def record_recommendations(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        playbook_name: str,
        action_count: int,
        actor: str = "RESPONSE_PLANNER",
    ) -> IncidentEvent:
        """5. Record response recommendations."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="RECOMMENDATIONS",
            actor=actor,
            action="GENERATE_RESPONSE_PLAN",
            description=f"Playbook '{playbook_name}' applied: {action_count} containment actions recommended.",
            payload_data={"playbook_name": playbook_name, "action_count": action_count},
        )

    @classmethod
    async def record_approval(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        action_id: uuid.UUID,
        action_name: str,
        approver: str,
        comment: str = "",
    ) -> IncidentEvent:
        """6. Record human action approval."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="APPROVALS",
            actor=approver,
            action="APPROVE_ACTION",
            object_id=str(action_id),
            description=f"Response action '{action_name}' approved by {approver}. Comment: {comment or 'None'}",
            payload_data={
                "action_id": str(action_id),
                "action_name": action_name,
                "comment": comment,
            },
        )

    @classmethod
    async def record_rejection(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        action_id: uuid.UUID,
        action_name: str,
        approver: str,
        comment: str = "",
    ) -> IncidentEvent:
        """7. Record action rejection."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="REJECTIONS",
            actor=approver,
            action="REJECT_ACTION",
            object_id=str(action_id),
            description=f"Response action '{action_name}' rejected by {approver}. Reason: {comment or 'None'}",
            payload_data={
                "action_id": str(action_id),
                "action_name": action_name,
                "reason": comment,
            },
        )

    @classmethod
    async def record_mock_action(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        action_name: str,
        mock_result: dict[str, Any],
        actor: str = "SIMULATION_SERVICE",
    ) -> IncidentEvent:
        """8. Record simulated infrastructure containment action."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="MOCK_ACTIONS",
            actor=actor,
            action="EXECUTE_MOCK_ACTION",
            description=f"Simulated action '{action_name}' executed on sandbox infrastructure.",
            payload_data={
                "action_name": action_name,
                "mock_result": mock_result,
                "safety_disclaimer": "SIMULATED ACTION \u2014 No production system was modified.",
            },
        )

    @classmethod
    async def record_compliance(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        framework: str,
        deadline: datetime,
        requires_notification: bool,
        actor: str = "COMPLIANCE_ENGINE",
    ) -> IncidentEvent:
        """9. Record regulatory compliance assessment."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="COMPLIANCE",
            actor=actor,
            action="ASSESS_COMPLIANCE",
            description=f"{framework} assessment concluded. Notification required: {requires_notification}. Deadline: {deadline.isoformat()}.",
            payload_data={
                "framework": framework,
                "deadline": deadline.isoformat(),
                "requires_notification": requires_notification,
            },
        )

    @classmethod
    async def record_report(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        report_id: uuid.UUID,
        report_type: str,
        actor: str = "REPORT_SERVICE",
    ) -> IncidentEvent:
        """10. Record incident report generation."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="REPORT",
            actor=actor,
            action="DRAFT_REPORT",
            object_id=str(report_id),
            description=f"Official incident report ({report_type}) generated and persisted.",
            payload_data={"report_id": str(report_id), "report_type": report_type},
        )

    @classmethod
    async def record_verification(
        cls,
        session: AsyncSession,
        incident_id: uuid.UUID,
        result_status: str,
        total_events: int,
        actor: str = "AUDIT_VERIFIER",
    ) -> IncidentEvent:
        """11. Record timeline cryptographic verification."""
        return await cls.append_event(
            session=session,
            incident_id=incident_id,
            event_type="VERIFICATION",
            actor=actor,
            action="VERIFY_CHAIN",
            description=f"Timeline hash chain verification executed: status is {result_status} across {total_events} events.",
            payload_data={"result": result_status, "total_events": total_events},
        )
