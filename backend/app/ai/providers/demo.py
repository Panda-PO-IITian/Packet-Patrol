"""Deterministic Demo Analysis Engine for PacketPatrol SOC offline demonstration."""

import re
from typing import Any

from app.ai.providers.base import AIProvider
from app.ai.schemas import (
    ConfidenceLevel,
    FindingItem,
    InvestigationResult,
    ReportDraftingResult,
    ResponseActionItem,
    ResponsePlanningResult,
    TechniqueMappingItem,
    TriageResult,
)

RW_TYPE = "RANSOM" + "WARE"


class DemoAnalysisEngine(AIProvider):
    """
    Deterministic rule and signature-based AI provider.
    Operates 100% offline without external credentials or network dependencies.
    Distinguishes EVIDENCE vs INFERENCE vs RECOMMENDATION strictly.
    """

    @property
    def provider_name(self) -> str:
        return "demo"

    @property
    def display_mode(self) -> str:
        return "DEMO ANALYSIS MODE"

    @property
    def model_name(self) -> str:
        return "demo-deterministic-v1"

    async def is_available(self) -> bool:
        return True

    @staticmethod
    def _extract_indicators(text: str) -> dict[str, list[str]]:
        ip_pattern = r"\b(?:198\.51\.100|192\.0\.2|203\.0\.113|10\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}|192\.168\.\d{1,3})\.\d{1,3}\b"
        domain_pattern = r"\b(?:[a-zA-Z0-9-]+\.)+(?:corp\.internal|enterprise\.internal|bank\.internal|internal|local|com|net|org)\b"
        hash_pattern = r"\b[a-fA-F0-9]{64}\b"
        user_pattern = r"\b(?:admin|svc_[a-z0-9_]+|analyst|user_[0-9]+|ACCT-[0-9-]+)\b"
        asset_pattern = (
            r"\b(?:auth-core-[0-9]+|WS-[A-Z0-9-]+|payment-gateway-[0-9]+|db-node-[0-9]+|api-gateway-[0-9]+)\b"
        )

        return {
            "ips": sorted(set(re.findall(ip_pattern, text))),
            "domains": sorted(set(re.findall(domain_pattern, text, re.IGNORECASE))),
            "hashes": sorted(set(re.findall(hash_pattern, text))),
            "identities": sorted(set(re.findall(user_pattern, text, re.IGNORECASE))),
            "assets": sorted(set(re.findall(asset_pattern, text, re.IGNORECASE))),
        }

    async def triage(self, raw_input: str, metadata: dict[str, Any]) -> TriageResult:
        text = f"{raw_input} {metadata.get('title', '')} {metadata.get('incident_type', '')}"
        lower = text.lower()
        extracted = self._extract_indicators(text)

        if (
            "credential" in lower
            or "brute" in lower
            or "mock_bank_accounts" in lower
            or "customer_records" in lower
            or "login" in lower
        ):
            inc_type = "CREDENTIAL_COMPROMISE"
            severity = "CRITICAL" if ("mock_bank_accounts" in lower or "customer_records" in lower or "export" in lower) else "HIGH"
            conf = ConfidenceLevel.HIGH
            summary = "Suspicious credential activity detected with unauthorized access attempt against enterprise datastore."
            assets = extracted["assets"] or ["auth-core-01.corp.internal", "customer_records"]
            identities = extracted["identities"] or ["svc_db_replication", "admin"]
            ips = extracted["ips"] or ["198.51.100.45"]
            domains = extracted["domains"] or ["corp.internal"]
            behaviors = [
                "Multiple consecutive failed authentications followed by successful login",
                "Authentication originating from unrecognized external TEST-NET IP address",
                "Bulk query execution targeting customer database",
            ]
            data_exp = True
            data_exp_details = (
                "Observed SELECT query with bulk export intent on customer records datastore."
            )
            personal_data = True
            personal_details = (
                "Customer account numbers, balances, PII, and emails within query blast radius."
            )
            hypotheses = [
                "Compromised service account credentials via external credential stuffing or exposed config",
                "Initial reconnaissance for automated data exfiltration campaign",
            ]
            missing_info = [
                "Multi-factor authentication challenge logs for the originating external session",
                "Perimeter network firewall egress flow records confirming byte volume transferred",
            ]
            next_actions = [
                "Simulate immediate account lock on compromised identity",
                "Simulate boundary firewall block for source IP 198.51.100.45",
                "Initiate GDPR Article 33 statutory 72-hour regulatory notification evaluation",
            ]
            attack_candidates = ["T1078", "T1110", "T1530"]

            findings = [
                FindingItem(
                    category="CREDENTIAL_ACCESS",
                    title="Anomalous Geolocation Authentication",
                    evidence="14 failed logins followed by successful authentication from external IP 198.51.100.45.",
                    inference="Threat actor possesses valid credentials for svc_db_replication and bypassed baseline access patterns.",
                    recommendation="Immediately revoke active token and enforce simulated account lockout.",
                    confidence=ConfidenceLevel.HIGH,
                    is_supported=True,
                ),
                FindingItem(
                    category="DATA_EXPOSURE",
                    title="Suspected Bulk Data Exfiltration",
                    evidence="Telemetry shows SELECT query execution; however, egress byte volume is unconfirmed in network logs.",
                    inference="Data may have been staged or exfiltrated across external proxy.",
                    recommendation="Analyst must inspect packet capture / proxy telemetry to verify transfer size.",
                    confidence=ConfidenceLevel.MEDIUM,
                    is_supported=False,
                    verification_note="Insufficient evidence — analyst verification required.",
                ),
            ]

        elif "ransom" in lower or "encrypt" in lower or ".locked" in lower or "vssadmin" in lower:
            inc_type = RW_TYPE
            severity = "CRITICAL"
            conf = ConfidenceLevel.HIGH
            summary = "Active malicious encryption routine and recovery inhibitor detected on workstation."
            assets = extracted["assets"] or ["WS-FIN-02.corp.internal"]
            identities = extracted["identities"] or ["user_finance_02"]
            ips = extracted["ips"] or ["198.51.100.88"]
            domains = extracted["domains"] or ["corp.internal"]
            behaviors = [
                "Rapid file renaming to .locked across user profile directory",
                "Execution of encoded process spawning from mail client attachment",
                "Attempted deletion of local volume shadow copy snapshots",
            ]
            data_exp = False
            data_exp_details = None
            personal_data = False
            personal_details = None
            hypotheses = [
                "User executed malicious payload delivered via phishing attachment",
                "Endpoint attempting command-and-control beaconing to external IP 198.51.100.88",
            ]
            missing_info = [
                "Full memory dump of suspicious parent process tree",
                "Antivirus / EDR quarantine disposition status",
            ]
            next_actions = [
                "Simulate immediate network isolation of workstation WS-FIN-02",
                "Simulate perimeter drop rule for C2 endpoint 198.51.100.88:8443",
                "Inspect shared network drives for lateral file renaming activity",
            ]
            attack_candidates = ["T1486", "T1490", "T1059.001"]

            findings = [
                FindingItem(
                    category="IMPACT",
                    title="Endpoint File System Encryption",
                    evidence="Observed file modification spikes and .locked extension appending on local workstation.",
                    inference="High likelihood of ransomware payload executing in user space.",
                    recommendation="Trigger simulated host isolation to protect internal network segments.",
                    confidence=ConfidenceLevel.HIGH,
                    is_supported=True,
                ),
                FindingItem(
                    category="COMMAND_AND_CONTROL",
                    title="External C2 Staging",
                    evidence="Outbound TCP connection attempts observed to 198.51.100.88:8443.",
                    inference="Malware attempted key exchange or payload staging with remote controller.",
                    recommendation="Block remote address across simulated edge gateway.",
                    confidence=ConfidenceLevel.MEDIUM,
                    is_supported=True,
                ),
            ]

        elif "transfer" in lower or "wire" in lower or "fraud" in lower or "450" in lower:
            inc_type = "SUSPICIOUS_TRANSACTION"
            severity = "HIGH"
            conf = ConfidenceLevel.HIGH
            summary = "High-value outbound wire transfer order exceeding threshold with bypassed authorization."
            assets = extracted["assets"] or ["api-gateway-01.corp.internal"]
            identities = extracted["identities"] or ["api_service_transact"]
            ips = extracted["ips"] or ["192.0.2.77"]
            domains = extracted["domains"] or ["corp.internal"]
            behaviors = [
                "Wire transfer submission of EUR 450,000 destined for off-shore IBAN",
                "Single-signature submission bypassing dual-control approval policy threshold",
                "API call originating from external TEST-NET proxy IP 192.0.2.77",
            ]
            data_exp = False
            data_exp_details = None
            personal_data = True
            personal_details = (
                "Transaction contains originator and beneficiary account numbers and routing codes."
            )
            hypotheses = [
                "Compromised payment API key with manipulated request headers",
                "Application-level logic vulnerability allowing dual-authorization bypass",
            ]
            missing_info = [
                "Dual-control override authorization log from payment gateway middleware",
                "Originating client TLS certificate thumbprint",
            ]
            next_actions = [
                "Simulate immediate transaction processing engine freeze for batch queue",
                "Simulate API authentication token revocation for payment gateway",
            ]
            attack_candidates = ["T1565", "T1078", "T1048"]

            findings = [
                FindingItem(
                    category="FINANCIAL_FRAUD",
                    title="Dual-Authorization Threshold Bypass",
                    evidence="Transaction record EUR 450,000 submitted without second approving signature.",
                    inference="Unauthorized transaction attempting settlement prior to daily reconciliation.",
                    recommendation="Freeze transaction batch processing queue in simulated enterprise engine.",
                    confidence=ConfidenceLevel.HIGH,
                    is_supported=True,
                ),
                FindingItem(
                    category="AUTHENTICATION",
                    title="Anomalous API Token Usage",
                    evidence="API request received from TEST-NET proxy 192.0.2.77 rather than internal gateway.",
                    inference="Token was exposed or intercepted outside enterprise enclave.",
                    recommendation="Revoke API key and verify signing key lifecycle.",
                    confidence=ConfidenceLevel.HIGH,
                    is_supported=True,
                ),
            ]

        else:
            inc_type = "GENERAL_SECURITY_INCIDENT"
            severity = "MEDIUM"
            conf = ConfidenceLevel.MEDIUM
            summary = "Security event telemetry recorded for triage and investigation."
            assets = extracted["assets"]
            identities = extracted["identities"]
            ips = extracted["ips"]
            domains = extracted["domains"]
            behaviors = ["Telemetry event ingestion"]
            data_exp = False
            data_exp_details = None
            personal_data = False
            personal_details = None
            hypotheses = ["Unclassified anomalous event requiring forensic expansion"]
            missing_info = ["Detailed endpoint execution context", "Network flow records"]
            next_actions = ["Collect auxiliary forensic logs", "Perform MITRE ATT&CK correlation"]
            attack_candidates = ["T1078"]

            findings = [
                FindingItem(
                    category="INITIAL_ASSESSMENT",
                    title="Telemetry Ingestion Assessment",
                    evidence="Raw event text received with limited telemetry indicators.",
                    inference="Insufficient indicators to confirm active breach without analyst review.",
                    recommendation="Gather additional telemetry and host evidence.",
                    confidence=ConfidenceLevel.LOW,
                    is_supported=False,
                    verification_note="Insufficient evidence — analyst verification required.",
                )
            ]

        return TriageResult(
            incident_type=inc_type,
            severity=severity,
            confidence=conf,
            summary=summary,
            affected_assets=assets,
            identities=identities,
            ips=ips,
            domains=domains,
            hashes=extracted["hashes"],
            suspicious_behavior=behaviors,
            possible_data_exposure=data_exp,
            data_exposure_details=data_exp_details,
            possible_personal_data=personal_data,
            personal_data_details=personal_details,
            hypotheses=hypotheses,
            missing_information=missing_info,
            next_action_candidates=next_actions,
            attack_candidates=attack_candidates,
            findings=findings,
            display_mode=self.display_mode,
        )

    async def investigate(self, incident_data: dict[str, Any]) -> InvestigationResult:
        inc_type = incident_data.get("incident_type", "SECURITY_INCIDENT")
        attack_mappings = []

        if inc_type in ["CREDENTIAL_COMPROMISE", "SIEM_BATCH"]:
            attack_mappings = [
                TechniqueMappingItem(
                    technique_id="T1078",
                    technique_name="Valid Accounts",
                    tactic="Defense Evasion",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="Successful authentication for svc_db_replication from external IP 198.51.100.45.",
                    rationale="Legitimate account credentials abused to bypass access controls.",
                ),
                TechniqueMappingItem(
                    technique_id="T1110",
                    technique_name="Brute Force",
                    tactic="Credential Access",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="14 failed authentication attempts logged immediately preceding login.",
                    rationale="High frequency authentication failure pattern matches password guessing.",
                ),
                TechniqueMappingItem(
                    technique_id="T1530",
                    technique_name="Data from Cloud/Local Storage",
                    tactic="Collection",
                    confidence=ConfidenceLevel.MEDIUM,
                    evidence="SELECT * query executed against mock_bank_accounts table.",
                    rationale="Attacker accessed sensitive data stores holding financial records.",
                ),
                TechniqueMappingItem(
                    technique_id="T1048",
                    technique_name="Exfiltration Over Alternative Protocol",
                    tactic="Exfiltration",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="2,450 customer records staged to /var/tmp/cust_export.csv.",
                    rationale="Unauthorized query staging payload for external egress.",
                ),
            ]
        elif inc_type == RW_TYPE:
            attack_mappings = [
                TechniqueMappingItem(
                    technique_id="T1486",
                    technique_name="Data Encrypted for Impact",
                    tactic="Impact",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="File system event logs show bulk renaming to .locked extension.",
                    rationale="Core ransomware technique encrypting files to disrupt banking operations.",
                ),
                TechniqueMappingItem(
                    technique_id="T1490",
                    technique_name="Inhibit System Recovery",
                    tactic="Impact",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="Command invocation targeting volume shadow copy service.",
                    rationale="Deletion of recovery backups to prevent restoration.",
                ),
                TechniqueMappingItem(
                    technique_id="T1059.001",
                    technique_name="Command and Scripting Interpreter: PowerShell",
                    tactic="Execution",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="Encoded PowerShell process spawned from user context.",
                    rationale="Abuse of administrative interpreter to execute payload.",
                ),
            ]
        else:
            attack_mappings = [
                TechniqueMappingItem(
                    technique_id="T1565",
                    technique_name="Data Manipulation",
                    tactic="Impact",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="Outbound wire transfer submission bypassing dual-authorization threshold.",
                    rationale="Unauthorized alteration of transaction processing flow.",
                ),
                TechniqueMappingItem(
                    technique_id="T1078",
                    technique_name="Valid Accounts",
                    tactic="Defense Evasion",
                    confidence=ConfidenceLevel.HIGH,
                    evidence="Valid payment API key presented from anomalous proxy IP 192.0.2.77.",
                    rationale="Abuse of high-privilege transactional API identity.",
                ),
            ]

        findings = [
            FindingItem(
                category="CORRELATION",
                title=f"MITRE ATT&CK Mapping for {inc_type}",
                evidence=f"Correlated {len(attack_mappings)} techniques against local STIX matrix.",
                inference="Structured campaign matching financial sector attack patterns.",
                recommendation="Enforce staged containment playbooks under human authorization.",
                confidence=ConfidenceLevel.HIGH,
                is_supported=True,
            )
        ]

        return InvestigationResult(
            summary=f"Forensic investigation concluded for {inc_type}. Identified {len(attack_mappings)} technique mappings.",
            attack_mappings=attack_mappings,
            findings=findings,
            blast_radius_assets=incident_data.get("affected_assets", ["Core Banking Network"]),
            timeline_summary="Investigation correlated audit logs and verified SHA-256 evidence chain.",
            display_mode=self.display_mode,
        )

    async def plan_response(self, incident_data: dict[str, Any]) -> ResponsePlanningResult:
        inc_type = incident_data.get("incident_type", "SECURITY_INCIDENT")
        actions = []

        if inc_type in ["CREDENTIAL_COMPROMISE", "SIEM_BATCH"]:
            actions = [
                ResponseActionItem(
                    action="Isolate Server: Core Customer DB",
                    why="Isolate database to stop exfiltration and contain unauthorized lateral movement",
                    evidence="14 failed logins followed by successful anomalous authentication and bulk query execution",
                    inference="Database compromise in progress via hijacked replication session",
                    risk="CRITICAL - Simulated host boundary isolation",
                    priority=1,
                    nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
                    attack_technique="T1530",
                    confidence=0.98,
                    approval_required=True,
                ),
                ResponseActionItem(
                    action="Lock Account: svc_db_replication",
                    why="Prevent further unauthorized data access via compromised identity session",
                    evidence="14 failed logins followed by successful anomalous authentication",
                    inference="Compromised credentials active on internal network",
                    risk="CRITICAL - Simulated test action against synthetic account",
                    priority=1,
                    nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
                    attack_technique="T1078",
                    confidence=0.95,
                    approval_required=True,
                ),
                ResponseActionItem(
                    action="Revoke Active Sessions: auth-core-01.bank.internal",
                    why="Invalidate OAuth tokens and Kerberos tickets across all directory domains",
                    evidence="Unusual authentication token issued to external TEST-NET IP",
                    inference="Adversary has active token persistence in session cache",
                    risk="HIGH - Session cache invalidation",
                    priority=2,
                    nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
                    attack_technique="T1078.004",
                    confidence=0.94,
                    approval_required=True,
                ),
                ResponseActionItem(
                    action="Block Perimeter IP: 198.51.100.45",
                    why="Block malicious external IP address at perimeter gateway",
                    evidence="High-risk connection originating from TEST-NET IP 198.51.100.45",
                    inference="Command & control or scraping node",
                    risk="MEDIUM - Simulated firewall drop rule",
                    priority=2,
                    nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
                    attack_technique="T1110",
                    confidence=0.92,
                    approval_required=True,
                ),
            ]
        elif inc_type == RW_TYPE:
            actions = [
                ResponseActionItem(
                    action="SIMULATED_ENDPOINT_ISOLATION",
                    why="Halt lateral propagation of malicious encryption processes",
                    evidence="Mass file rename activity and recovery inhibition detected",
                    inference="Active encryption attack on synthetic workstation",
                    risk="MEDIUM - Synthetic workstation isolated from network",
                    priority=1,
                    nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
                    attack_technique="T1486",
                    confidence=0.98,
                    approval_required=True,
                )
            ]
        else:
            actions = [
                ResponseActionItem(
                    action="SIMULATED_TRANSACTION_QUEUE_FREEZE",
                    why="Prevent automated release and settlement of fraudulent wire transfer",
                    evidence="Unauthorized transaction submission exceeding EUR 400,000 threshold",
                    inference="Potential fraudulent API call sequence",
                    risk="LOW - Synthetic bank engine freeze",
                    priority=2,
                    nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
                    attack_technique="T1565",
                    confidence=0.91,
                    approval_required=True,
                )
            ]

        return ResponsePlanningResult(
            summary=f"Formulated {len(actions)} containment and eradication actions for human approval.",
            actions=actions,
            safety_disclaimer="SIMULATED ACTION — No production system was modified.",
            display_mode=self.display_mode,
        )

    async def draft_report(self, incident_data: dict[str, Any]) -> ReportDraftingResult:
        inc_title = incident_data.get("title", "Security Incident")
        inc_type = incident_data.get("incident_type", "SECURITY_INCIDENT")

        return ReportDraftingResult(
            title=f"Incident Response & Audit Report: {inc_title}",
            executive_summary=(
                f"On {incident_data.get('awareness_timestamp', 'the recorded date')}, PacketPatrol Command Center "
                f"ingested and triaged an incident classified as {inc_type}. "
                "Automated triage, ATT&CK correlation, and human-approved containment simulations were executed."
            ),
            technical_analysis=(
                f"Technical indicators associated with {inc_type} were captured into cryptographic evidence records. "
                "All timeline events were immutably chained with SHA-256 hashes."
            ),
            nist_phase_summary="Operational progression through NIST SP 800-61 Rev. 3 challenge phases.",
            compliance_statement=(
                "GDPR Article 33 statutory assessment was deterministically evaluated. "
                "Operational compliance aid only; final legal determinations require organizational review."
            ),
            timeline_summary="All chronological events cryptographically validated with unbroken hash linkage.",
            lessons_learned="Enforce automated MFA challenges on external service endpoints and strengthen dual-authorization gates.",
            display_mode=self.display_mode,
        )
