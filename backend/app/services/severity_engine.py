"""Automated, explainable SOC Severity Assessment Engine.

Evaluates multi-factor risk signals from raw telemetry, SIEM alerts,
attack indicators, and regulatory implications to deterministically score
and classify incidents without manual human guessing.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass
class SeverityAssessment:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    score: float  # 1.0 to 10.0
    confidence: str  # HIGH, MEDIUM, LOW
    factors: list[dict[str, Any]]
    rationale: str
    version: str = "1.0.0-soc-rule-matrix"
    assessed_at: datetime = None

    def __post_init__(self):
        if self.assessed_at is None:
            self.assessed_at = datetime.now(UTC)


class SeverityEngine:
    VERSION = "1.0.0-soc-rule-matrix"

    RULES = [
        {
            "id": "RANSOMWARE_ENCRYPTION_ACTIVE",
            "name": "Active Ransomware or Host Encryption",
            "weight": 4.5,
            "keywords": ["ransom", "encrypt", ".locked", "decryptor", "ransomware", "shadow copies", "vssadmin"],
            "description": "Evidence of cryptographic file locking, ransomware binaries, or extortion demands.",
        },
        {
            "id": "CUSTOMER_DATA_EXFILTRATION",
            "name": "Customer PII or Financial Data Exfiltration",
            "weight": 3.5,
            "keywords": ["customer_records", "exfiltration", "staged to", "pii", "bulk export", "data exposure", "credit card", "bank records", "database dump"],
            "description": "Sensitive customer, identity, or financial records accessed and prepared for external transfer.",
        },
        {
            "id": "PRIVILEGED_ACCOUNT_COMPROMISE",
            "name": "Privileged or Service Account Takeover",
            "weight": 3.0,
            "keywords": ["svc_db_replication", "domain admin", "root", "administrator", "privileged account", "golden ticket", "shadow admin"],
            "description": "Elevation or compromise of high-privilege credentials capable of broad system access.",
        },
        {
            "id": "CRITICAL_INFRASTRUCTURE_IMPACT",
            "name": "Production Database or Infrastructure Threat",
            "weight": 2.5,
            "keywords": ["core customer db", "transaction db", "payment gateway", "domain controller", "active directory", "kubernetes", "cloud production"],
            "description": "Core enterprise infrastructure, payment flows, or authoritative directory services directly targeted.",
        },
        {
            "id": "ACTIVE_LATERAL_MOVEMENT",
            "name": "Internal Lateral Movement",
            "weight": 2.5,
            "keywords": ["lateral movement", "psexec", "mimikatz", "pass-the-hash", "wmi execution", "internal pivot", "smb spread"],
            "description": "Adversary traversing from initial breach host to internal enterprise tiers.",
        },
        {
            "id": "REGULATORY_BREACH_POTENTIAL",
            "name": "Regulatory & GDPR Notification Trigger",
            "weight": 2.0,
            "keywords": ["gdpr", "article 33", "regulatory", "mandatory disclosure", "customer notification", "72-hour"],
            "description": "Material likelihood of personal data breach invoking mandatory regulatory supervisory notice.",
        },
        {
            "id": "CREDENTIAL_STUFFING_OR_BRUTE_FORCE",
            "name": "Authentication Flood / Credential Stuffing",
            "weight": 1.5,
            "keywords": ["failed login", "brute force", "credential stuffing", "password spray", "mfa push fatigue"],
            "description": "Automated or repeated authentication attempts targeting identity perimeter.",
        },
        {
            "id": "UNAUTHORIZED_EXTERNAL_COMMUNICATION",
            "name": "C2 or Suspicious External Egress",
            "weight": 1.5,
            "keywords": ["c2", "command and control", "beaconing", "cobalt strike", "test-net", "unauthorized egress", "proxy tunnel"],
            "description": "Outbound communication to untrusted, anomalous, or foreign infrastructure.",
        },
        {
            "id": "VOLUMETRIC_DENIAL_OF_SERVICE",
            "name": "Denial of Service / Service Disruption",
            "weight": 1.5,
            "keywords": ["ddos", "syn flood", "amplification", "volumetric attack", "packet flood"],
            "description": "Traffic flood or resource exhaustion causing availability degradation.",
        },
        {
            "id": "BENIGN_OR_FALSE_POSITIVE",
            "name": "Authorized Operational or Vulnerability Activity",
            "weight": -5.0,
            "keywords": ["authorized vulnerability", "nessus", "scheduled maintenance", "approved change ticket", "benign false positive", "secops_scanner"],
            "description": "Activity corroborated by approved change management or scheduled enterprise scanner.",
        },
    ]

    @classmethod
    def assess(
        cls,
        raw_input: str | dict | list,
        title: str = "",
        description: str = "",
        incident_type: str = "",
        initial_severity: str | None = None,
        findings: list[str] | None = None,
        evidence_descriptions: list[str] | None = None,
    ) -> SeverityAssessment:
        """
        Calculates deterministic severity assessment based on multi-factor SOC rules.
        """
        # Combine all telemetry into searchable context
        search_corpus = [
            title,
            description,
            incident_type,
            str(raw_input),
            " ".join(findings or []),
            " ".join(evidence_descriptions or []),
        ]
        text_to_analyze = " ".join(search_corpus).lower()

        # Baseline score depends on incident type classification
        type_upper = (incident_type or "").upper()
        if "RANSOMWARE" in type_upper:
            base_score = 6.0
        elif "CREDENTIAL" in type_upper or "DATA_EXPOSURE" in type_upper or "BREACH" in type_upper:
            base_score = 4.5
        elif "FALSE_POSITIVE" in type_upper or "BENIGN" in type_upper:
            base_score = 1.5
        elif "INSIDER" in type_upper or "LATERAL" in type_upper:
            base_score = 4.0
        elif "PHISHING" in type_upper:
            base_score = 3.5
        else:
            base_score = 3.0

        score = base_score
        triggered_factors: list[dict[str, Any]] = []

        is_false_positive = False

        for rule in cls.RULES:
            matched_keywords = [kw for kw in rule["keywords"] if kw in text_to_analyze]
            if matched_keywords:
                weight = rule["weight"]
                score += weight
                triggered_factors.append({
                    "factor_id": rule["id"],
                    "name": rule["name"],
                    "weight": weight,
                    "matched_keywords": matched_keywords[:3],
                    "description": rule["description"],
                })
                if rule["id"] == "BENIGN_OR_FALSE_POSITIVE":
                    is_false_positive = True

        if is_false_positive:
            score = min(score, 2.5)

        # Normalize score between 1.0 and 10.0
        score = max(1.0, min(10.0, round(score, 1)))

        # Determine severity level
        if score >= 8.0:
            severity = "CRITICAL"
        elif score >= 5.5:
            severity = "HIGH"
        elif score >= 3.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Determine confidence
        factor_count = len(triggered_factors)
        if is_false_positive or factor_count >= 3:
            confidence = "HIGH"
        elif factor_count >= 1:
            confidence = "MEDIUM"
        else:
            confidence = "LOW"

        # Build human-readable rationale
        if is_false_positive:
            rationale = (
                f"Assessed as LOW severity (Score: {score}/10.0, Confidence: {confidence}) because telemetry "
                "matches authorized administrative activity or approved vulnerability scan parameters."
            )
        elif severity == "CRITICAL":
            factor_names = [f["name"] for f in triggered_factors[:3]]
            rationale = (
                f"Assessed as CRITICAL severity (Score: {score}/10.0, Confidence: {confidence}) due to "
                f"acute threats: {', '.join(factor_names) or 'high-impact indicators'}. "
                "Immediate containment and executive escalation required."
            )
        elif severity == "HIGH":
            factor_names = [f["name"] for f in triggered_factors[:3]]
            rationale = (
                f"Assessed as HIGH severity (Score: {score}/10.0, Confidence: {confidence}) due to "
                f"confirmed indicators: {', '.join(factor_names) or 'active threat telemetry'}. "
                "Prioritize containment and credential revocation."
            )
        elif severity == "MEDIUM":
            factor_names = [f["name"] for f in triggered_factors[:2]]
            rationale = (
                f"Assessed as MEDIUM severity (Score: {score}/10.0, Confidence: {confidence}) with "
                f"moderate operational signals: {', '.join(factor_names) or 'suspicious anomalous patterns'}."
            )
        else:
            rationale = (
                f"Assessed as LOW severity (Score: {score}/10.0, Confidence: {confidence}). "
                "Minimal risk observed with low likelihood of active compromise."
            )

        return SeverityAssessment(
            severity=severity,
            score=score,
            confidence=confidence,
            factors=triggered_factors,
            rationale=rationale,
            version=cls.VERSION,
        )
