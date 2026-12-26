"""OASIS STIX 2.1 Cyber Threat Intelligence (CTI) Bundle generation service.
Converts incidents, IOCs, ATT&CK techniques, forensic evidence, and containment actions into standardized STIX 2.1 JSON.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.repositories.incident_repository import IncidentRepository
from app.repositories.investigation_repository import InvestigationRepository
from app.repositories.response_repository import ResponseRepository
from app.repositories.standards_repository import StandardsRepository


class STIXExportService:
    """Generates official OASIS STIX 2.1 JSON Bundles for interoperable threat intel sharing."""

    BANK_IDENTITY_ID = "identity--72727272-7272-4727-8727-727272727272"
    TLP_AMBER_ID = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"

    @classmethod
    def _format_timestamp(cls, dt: datetime | None) -> str:
        if not dt:
            return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    @classmethod
    def _generate_indicator_pattern(cls, ioc_type: str, value: str) -> str:
        ioc_upper = (ioc_type or "").upper()
        clean_val = value.replace("'", "\\'")
        if ioc_upper in ["IP", "IPV4", "IP_ADDRESS"]:
            return f"[ipv4-addr:value = '{clean_val}']"
        if ioc_upper in ["DOMAIN", "HOSTNAME", "FQDN"]:
            return f"[domain-name:value = '{clean_val}']"
        if ioc_upper in ["SHA256", "HASH", "FILE_HASH"]:
            return f"[file:hashes.'SHA-256' = '{clean_val}']"
        if ioc_upper in ["URL", "URI"]:
            return f"[url:value = '{clean_val}']"
        if ioc_upper in ["EMAIL", "USER", "ACCOUNT"]:
            return f"[user-account:account_login = '{clean_val}']"
        return f"[artifact:payload_bin = '{clean_val}']"

    @classmethod
    async def generate_stix_bundle(
        cls, session: AsyncSession, incident_id: uuid.UUID
    ) -> dict[str, Any]:
        inc_repo = IncidentRepository(session)
        incident = await inc_repo.get_by_id(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        inv_repo = InvestigationRepository(session)
        iocs = await inv_repo.get_iocs(incident_id)
        evidence_list = await inv_repo.get_evidence(incident_id)

        std_repo = StandardsRepository(session)
        incident_techs = await std_repo.get_incident_techniques(incident_id)

        resp_repo = ResponseRepository(session)
        actions = await resp_repo.get_actions_by_incident(incident_id)

        created_str = cls._format_timestamp(incident.awareness_timestamp or incident.created_at)
        modified_str = cls._format_timestamp(incident.updated_at or incident.created_at)

        objects: list[dict[str, Any]] = []

        # 1. TLP Marking Definition SDO (TLP:AMBER+STRICT)
        objects.append({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": cls.TLP_AMBER_ID,
            "created": "2020-01-01T00:00:00.000Z",
            "definition_type": "tlp",
            "name": "TLP:AMBER",
            "definition": {"tlp": "amber"},
        })

        # 2. Bank SOC Identity SDO
        objects.append({
            "type": "identity",
            "spec_version": "2.1",
            "id": cls.BANK_IDENTITY_ID,
            "created": created_str,
            "modified": modified_str,
            "name": "PacketPatrol Regulated Banking SOC",
            "description": "Enterprise Security Operations Center & Incident Command",
            "identity_class": "organization",
            "sectors": ["financial-services"],
            "contact_information": "soc-command@defense.bank.internal",
            "object_marking_refs": [cls.TLP_AMBER_ID],
        })

        # 3. Incident SDO
        stix_incident_id = f"incident--{incident.id}"
        objects.append({
            "type": "incident",
            "spec_version": "2.1",
            "id": stix_incident_id,
            "created": created_str,
            "modified": modified_str,
            "name": incident.title,
            "description": incident.description or "Automated detection of security anomaly and potential breach.",
            "labels": [
                incident.incident_type.lower().replace("_", "-"),
                incident.severity.lower(),
                "financial-institution",
                "regulated-banking",
            ],
            "confidence": 90,
            "created_by_ref": cls.BANK_IDENTITY_ID,
            "object_marking_refs": [cls.TLP_AMBER_ID],
            "external_references": [
                {
                    "source_name": "packetpatrol-incident-id",
                    "external_id": str(incident.id),
                }
            ],
        })

        # 4. Indicator SDOs & Relationships
        for ioc in iocs:
            stix_ind_id = f"indicator--{ioc.id}"
            pattern = cls._generate_indicator_pattern(ioc.ioc_type, ioc.value)
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": stix_ind_id,
                "created": cls._format_timestamp(ioc.created_at),
                "modified": cls._format_timestamp(ioc.created_at),
                "name": f"IOC ({ioc.ioc_type}): {ioc.value}",
                "description": ioc.context or f"Identified IOC ({ioc.ioc_type}) extracted during triage",
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": cls._format_timestamp(ioc.created_at),
                "indicator_types": ["malicious-activity"] if ioc.is_malicious else ["anomalous-activity"],
                "confidence": 85,
                "created_by_ref": cls.BANK_IDENTITY_ID,
                "object_marking_refs": [cls.TLP_AMBER_ID],
            })

            # Relationship: Indicator indicates Incident
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": cls._format_timestamp(ioc.created_at),
                "modified": cls._format_timestamp(ioc.created_at),
                "relationship_type": "indicates",
                "source_ref": stix_ind_id,
                "target_ref": stix_incident_id,
                "created_by_ref": cls.BANK_IDENTITY_ID,
            })

        # 5. Attack Pattern SDOs (MITRE ATT&CK) & Relationships
        for tech in incident_techs:
            tech_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"https://attack.mitre.org/techniques/{tech.technique_id}")
            stix_ap_id = f"attack-pattern--{tech_uuid}"
            tech_detail = await std_repo.get_technique_by_id(tech.technique_id)
            name = tech_detail.name if tech_detail else f"MITRE ATT&CK {tech.technique_id}"
            desc = tech.rationale or (tech_detail.description if tech_detail else "Correlated MITRE technique")

            objects.append({
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": stix_ap_id,
                "created": cls._format_timestamp(tech.created_at),
                "modified": cls._format_timestamp(tech.created_at),
                "name": name,
                "description": desc,
                "confidence": 90 if tech.confidence == "HIGH" else 70,
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": tech.technique_id,
                        "url": f"https://attack.mitre.org/techniques/{tech.technique_id.replace('.', '/')}/",
                    }
                ],
                "kill_chain_phases": [
                    {
                        "kill_chain_name": "mitre-attack",
                        "phase_name": (tech_detail.tactic.lower().replace(" ", "-") if tech_detail else "defense-evasion"),
                    }
                ],
                "created_by_ref": cls.BANK_IDENTITY_ID,
            })

            # Relationship: Attack Pattern targets Incident
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": cls._format_timestamp(tech.created_at),
                "modified": cls._format_timestamp(tech.created_at),
                "relationship_type": "targets",
                "source_ref": stix_ap_id,
                "target_ref": stix_incident_id,
                "created_by_ref": cls.BANK_IDENTITY_ID,
            })

        # 6. Observed Data SDOs (Forensic Evidence Items)
        for ev in evidence_list:
            stix_obs_id = f"observed-data--{ev.id}"
            objects.append({
                "type": "observed-data",
                "spec_version": "2.1",
                "id": stix_obs_id,
                "created": cls._format_timestamp(ev.collected_at),
                "modified": cls._format_timestamp(ev.collected_at),
                "first_observed": cls._format_timestamp(ev.collected_at),
                "last_observed": cls._format_timestamp(ev.collected_at),
                "number_observed": 1,
                "objects": {
                    "0": {
                        "type": "file",
                        "name": ev.filename,
                        "hashes": {"SHA-256": ev.sha256},
                        "size": getattr(ev, "size", getattr(ev, "size_bytes", 0)),
                    }
                },
                "created_by_ref": cls.BANK_IDENTITY_ID,
            })

        # 7. Course of Action SDOs (Containment Playbooks)
        for act in actions:
            stix_coa_id = f"course-of-action--{act.id}"
            objects.append({
                "type": "course-of-action",
                "spec_version": "2.1",
                "id": stix_coa_id,
                "created": cls._format_timestamp(act.created_at),
                "modified": cls._format_timestamp(act.created_at),
                "name": act.action,
                "description": f"{getattr(act, 'description', None) or getattr(act, 'why', '')} (Status: {act.status})",
                "labels": [act.status.lower(), f"risk-{(getattr(act, 'risk_level', None) or getattr(act, 'risk', 'low')).lower()}"],
                "created_by_ref": cls.BANK_IDENTITY_ID,
            })

        bundle_id = f"bundle--{uuid.uuid4()}"
        return {
            "type": "bundle",
            "id": bundle_id,
            "spec_version": "2.1",
            "objects": objects,
        }

    @classmethod
    async def get_stix_summary(
        cls, session: AsyncSession, incident_id: uuid.UUID
    ) -> dict[str, Any]:
        bundle = await cls.generate_stix_bundle(session, incident_id)
        objs = bundle.get("objects", [])

        indicator_count = sum(1 for o in objs if o.get("type") == "indicator")
        attack_pattern_count = sum(1 for o in objs if o.get("type") == "attack-pattern")
        observed_data_count = sum(1 for o in objs if o.get("type") == "observed-data")
        action_count = sum(1 for o in objs if o.get("type") == "course-of-action")
        relationship_count = sum(1 for o in objs if o.get("type") == "relationship")

        return {
            "incident_id": str(incident_id),
            "bundle_id": bundle.get("id"),
            "spec_version": "2.1",
            "total_objects": len(objs),
            "indicator_count": indicator_count,
            "attack_pattern_count": attack_pattern_count,
            "observed_data_count": observed_data_count,
            "action_count": action_count,
            "relationship_count": relationship_count,
        }
