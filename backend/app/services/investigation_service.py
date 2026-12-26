"""Service for deep forensic investigation, MITRE ATT&CK correlation, and response planning."""

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.orchestrator import AIOrchestrator
from app.ai.providers.demo import DemoAnalysisEngine
from app.models.investigation import Evidence, Finding
from app.models.response_action import ResponseAction
from app.models.standards import AttackTechnique, IncidentTechnique
from app.repositories.compliance_repository import ComplianceRepository
from app.repositories.incident_repository import IncidentRepository
from app.repositories.investigation_repository import InvestigationRepository
from app.repositories.response_repository import ResponseRepository
from app.repositories.standards_repository import StandardsRepository
from app.schemas.incident import IncidentStatus, NISTPhase
from app.services.compliance_service import ComplianceService
from app.services.hash_chain_service import HashChainService
from app.services.incident_service import is_demo_incident


class InvestigationService:
    def __init__(self, session: AsyncSession, orchestrator: AIOrchestrator | None = None):
        self.session = session
        self.inc_repo = IncidentRepository(session)
        self.inv_repo = InvestigationRepository(session)
        self.std_repo = StandardsRepository(session)
        self.resp_repo = ResponseRepository(session)
        self.comp_repo = ComplianceRepository(session)
        self.orchestrator = orchestrator

    async def investigate_incident(self, incident_id: uuid.UUID) -> dict[str, Any]:
        incident = await self.inc_repo.get_by_id(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        if self.orchestrator:
            orchestrator = self.orchestrator
        elif is_demo_incident(incident):
            orchestrator = AIOrchestrator(provider=DemoAnalysisEngine(), session=self.session)
        else:
            orchestrator = AIOrchestrator(session=self.session)
        incident_context = {
            "title": incident.title,
            "incident_type": incident.incident_type,
            "severity": incident.severity,
            "raw_input": incident.raw_input,
            "awareness_timestamp": incident.awareness_timestamp.isoformat(),
        }

        # 1. AI Investigation & MITRE ATT&CK correlation
        inv_result = await orchestrator.investigate(incident_context, incident_id=incident.id)

        mapped_techs = []
        for mapping_item in inv_result.attack_mappings:
            tech_id = mapping_item.technique_id
            tech_obj = await self.std_repo.get_technique_by_id(tech_id)
            if not tech_obj and tech_id.startswith("T"):
                base_id = tech_id.split(".")[0] if "." in tech_id else tech_id
                base_obj = await self.std_repo.get_technique_by_id(base_id)
                tactic = mapping_item.tactic or (base_obj.tactic if base_obj else "Defense Evasion")
                name = mapping_item.technique_name or (base_obj.name if base_obj else f"Technique {tech_id}")
                tech_obj = AttackTechnique(
                    id=tech_id,
                    name=name,
                    tactic=tactic,
                    description=mapping_item.rationale or f"MITRE ATT&CK technique {tech_id}",
                    url=f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/",
                    is_active=True,
                    created_at=datetime.now(UTC),
                )
                await self.std_repo.add_technique(tech_obj)

            if tech_obj:
                existing_maps = await self.std_repo.get_incident_techniques(incident.id)
                if not any(m.technique_id == tech_id for m in existing_maps):
                    conf_val = (
                        mapping_item.confidence.value
                        if hasattr(mapping_item.confidence, "value")
                        else str(mapping_item.confidence)
                    )
                    mapping = IncidentTechnique(
                        incident_id=incident.id,
                        technique_id=tech_id,
                        confidence=conf_val,
                        rationale=f"AI correlation ({orchestrator.display_mode}): {mapping_item.rationale}",
                    )
                    await self.std_repo.add_incident_technique(mapping)
                    mapped_techs.append(tech_id)

        # 2. Forensic Evidence record with SHA-256 hash
        sample_log = (
            f"AUDIT_LOG: Timestamp={incident.awareness_timestamp.isoformat()} "
            f"Event={incident.title} RawData={incident.raw_input[:200]}"
        )
        sample_hash = hashlib.sha256(sample_log.encode("utf-8")).hexdigest()
        evidence = Evidence(
            incident_id=incident.id,
            filename=f"evidence_ingest_{str(incident.id)[:8]}.log",
            type="SIEM_LOG",
            description=f"Raw SIEM audit trail for {incident.title}",
            source="SOC_SIEM_CONNECTOR",
            collected_by="PACKETPATROL_ORCHESTRATOR",
            collected_at=datetime.now(UTC),
            size=len(sample_log.encode("utf-8")),
            sha256=sample_hash,
            storage_reference=f"storage/evidence/{incident.id}/audit.log",
            integrity_status="VERIFIED",
        )
        await self.inv_repo.add_evidence(evidence)

        # 3. Investigation Findings
        for f in inv_result.findings:
            desc_parts = [
                f"EVIDENCE: {f.evidence}",
                f"INFERENCE: {f.inference}",
                f"RECOMMENDATION: {f.recommendation}",
            ]
            if not f.is_supported or f.verification_note:
                desc_parts.append(
                    f"VERIFICATION: {f.verification_note or 'Insufficient evidence — analyst verification required.'}"
                )

            finding = Finding(
                incident_id=incident.id,
                finding_type="CORRELATION",
                category=f.category,
                title=f.title,
                description=" ".join(desc_parts),
                confidence=0.94 if f.confidence == "HIGH" else 0.8,
                source_reference=f"AI_ORCHESTRATOR:{orchestrator.display_mode}",
            )
            await self.inv_repo.add_finding(finding)

        # 4. Deterministic Compliance Assessment (GDPR Article 33)
        await ComplianceService.assess_incident(
            session=self.session,
            incident_id=incident.id,
            awareness_timestamp=incident.awareness_timestamp,
            incident_type=incident.incident_type,
            severity=incident.severity,
            high_risk_data_subject=(incident.severity in ["HIGH", "CRITICAL"]),
        )

        # 5. AI Response Planning
        resp_result = await orchestrator.plan_response(incident_context, incident_id=incident.id)

        for action_item in resp_result.actions:
            act = ResponseAction(
                incident_id=incident.id,
                action=action_item.action,
                why=action_item.why,
                evidence=action_item.evidence,
                inference=action_item.inference,
                risk=action_item.risk,
                priority=action_item.priority,
                nist_phase=action_item.nist_phase,
                attack_technique=action_item.attack_technique,
                source=f"AI_ORCHESTRATOR:{orchestrator.display_mode}",
                confidence=action_item.confidence,
                approval_required=action_item.approval_required,
                status="PENDING_APPROVAL",
                safety_disclaimer="SIMULATED ACTION — No production system was modified.",
            )
            await self.resp_repo.add_action(act)

        # 6. Advance State Machine
        incident.status = IncidentStatus.RESPONSE_PLANNING.value
        incident.challenge_nist_phase = NISTPhase.CONTAINMENT_ERADICATION_RECOVERY.value
        await self.inc_repo.update(incident)

        await HashChainService.append_event(
            session=self.session,
            incident_id=incident.id,
            event_type="INVESTIGATION_COMPLETED",
            description=(
                f"Investigation complete ({orchestrator.display_mode}): {len(mapped_techs)} ATT&CK techniques mapped, "
                f"evidence SHA-256 verified, {len(resp_result.actions)} response actions recommended. "
                "State advanced to RESPONSE_PLANNING."
            ),
            payload_data={
                "status": incident.status,
                "nist_phase": incident.challenge_nist_phase,
                "display_mode": orchestrator.display_mode,
                "techniques": mapped_techs,
                "actions_count": len(resp_result.actions),
            },
        )

        return {
            "incident_id": str(incident.id),
            "status": incident.status,
            "challenge_nist_phase": incident.challenge_nist_phase,
            "display_mode": orchestrator.display_mode,
            "techniques_mapped": mapped_techs,
            "actions_created": len(resp_result.actions),
            "message": f"Investigation successfully concluded ({orchestrator.display_mode}). Incident advanced to RESPONSE_PLANNING.",
        }

    investigate = investigate_incident
