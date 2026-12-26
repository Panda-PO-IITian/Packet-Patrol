"""Service for AI-assisted triage analysis (POST /incidents/{id}/analyze)."""

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.orchestrator import AIOrchestrator
from app.ai.providers.demo import DemoAnalysisEngine
from app.models.investigation import IOC, Finding
from app.repositories.incident_repository import IncidentRepository
from app.repositories.investigation_repository import InvestigationRepository
from app.schemas.incident import IncidentStatus
from app.services.hash_chain_service import HashChainService
from app.services.incident_service import is_demo_incident


class TriageService:
    def __init__(self, session: AsyncSession, orchestrator: AIOrchestrator | None = None):
        self.session = session
        self.inc_repo = IncidentRepository(session)
        self.inv_repo = InvestigationRepository(session)
        self.orchestrator = orchestrator

    async def analyze_incident(self, incident_id: uuid.UUID) -> dict[str, Any]:
        """Perform AI triage analysis using the AI Orchestrator."""
        incident = await self.inc_repo.get_by_id(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        # 1. Advance status to ANALYZING
        incident.status = IncidentStatus.ANALYZING.value
        await self.inc_repo.update(incident)

        await HashChainService.append_event(
            session=self.session,
            incident_id=incident.id,
            event_type="TRIAGE_STARTED",
            description="Automated AI triage analysis initiated.",
            payload_data={"status": incident.status},
        )

        # 2. Invoke AI Orchestrator
        if self.orchestrator:
            orchestrator = self.orchestrator
        elif is_demo_incident(incident):
            orchestrator = AIOrchestrator(provider=DemoAnalysisEngine(), session=self.session)
        else:
            orchestrator = AIOrchestrator(session=self.session)
        triage_result = await orchestrator.triage(
            raw_input=incident.raw_input,
            metadata={
                "title": incident.title,
                "incident_type": incident.incident_type,
                "severity": incident.severity,
            },
            incident_id=incident.id,
        )

        # 3. Update Incident based on AI analysis
        incident.severity = triage_result.severity
        incident.incident_type = triage_result.incident_type

        # 4. Persist extracted IOCs
        persisted_iocs = []
        for ip in triage_result.ips:
            ioc = IOC(
                incident_id=incident.id,
                ioc_type="IP",
                value=ip,
                context=f"AI Triage IOC extraction ({orchestrator.display_mode})",
                is_malicious=True,
            )
            persisted_iocs.append(await self.inv_repo.add_ioc(ioc))

        for account in triage_result.identities:
            ioc = IOC(
                incident_id=incident.id,
                ioc_type="ACCOUNT",
                value=account,
                context=f"AI Triage Identity extraction ({orchestrator.display_mode})",
                is_malicious=True,
            )
            persisted_iocs.append(await self.inv_repo.add_ioc(ioc))

        for h in triage_result.hashes:
            ioc = IOC(
                incident_id=incident.id,
                ioc_type="SHA256",
                value=h,
                context=f"AI Triage Hash extraction ({orchestrator.display_mode})",
                is_malicious=True,
            )
            persisted_iocs.append(await self.inv_repo.add_ioc(ioc))

        # 5. Persist structured findings (Distinguishing EVIDENCE vs INFERENCE vs RECOMMENDATION)
        persisted_findings = []
        for f in triage_result.findings:
            desc_parts = [
                f"EVIDENCE: {f.evidence}",
                f"INFERENCE: {f.inference}",
                f"RECOMMENDATION: {f.recommendation}",
            ]
            if not f.is_supported or f.verification_note:
                desc_parts.append(
                    f"VERIFICATION: {f.verification_note or 'Insufficient evidence — analyst verification required.'}"
                )

            conf_score = (
                0.95 if f.confidence == "HIGH" else (0.8 if f.confidence == "MEDIUM" else 0.5)
            )

            finding = Finding(
                incident_id=incident.id,
                finding_type="TRIAGE_FINDING",
                category=f.category,
                title=f.title,
                description=" ".join(desc_parts),
                confidence=conf_score,
                source_reference=f"AI_ORCHESTRATOR:{orchestrator.display_mode}",
            )
            persisted_findings.append(await self.inv_repo.add_finding(finding))

        # 6. Advance status to INVESTIGATING
        incident.status = IncidentStatus.INVESTIGATING.value
        await self.inc_repo.update(incident)

        await HashChainService.append_event(
            session=self.session,
            incident_id=incident.id,
            event_type="TRIAGE_COMPLETED",
            description=(
                f"Triage completed ({orchestrator.display_mode}): {len(persisted_iocs)} IOCs, "
                f"{len(persisted_findings)} findings. Confidence: {triage_result.confidence.value}. "
                "State advanced to INVESTIGATING."
            ),
            payload_data={
                "status": incident.status,
                "confidence": triage_result.confidence.value,
                "display_mode": orchestrator.display_mode,
                "iocs_count": len(persisted_iocs),
                "findings_count": len(persisted_findings),
            },
        )

        return {
            "incident_id": str(incident.id),
            "status": incident.status,
            "incident_type": incident.incident_type,
            "severity": incident.severity,
            "confidence": triage_result.confidence.value,
            "display_mode": orchestrator.display_mode,
            "summary": triage_result.summary,
            "findings_count": len(persisted_findings),
            "iocs_count": len(persisted_iocs),
            "affected_assets": triage_result.affected_assets,
            "missing_information": triage_result.missing_information,
            "next_actions": triage_result.next_action_candidates,
            "attack_candidates": triage_result.attack_candidates,
            "message": f"Triage analysis successfully performed ({orchestrator.display_mode}). Incident is now in INVESTIGATING state.",
        }

    analyze = analyze_incident
