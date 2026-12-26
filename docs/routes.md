# HTTP operations

[API guide](api.md) · [Local OpenAPI schema](http://127.0.0.1:8000/openapi.json)

Add the prefix `/api/v1` to each path. **Session** indicates bearer authentication. Individual records and actions can have additional access checks. **Lead** indicates a lead-only operation. Development simulations may be disabled in production. Body names refer to schemas in the interactive API. A dash means no request body is declared.

## Service

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| GET | `/health` | Public | — | 200 |
| GET | `/ready` | Public | — | 200 |

## Auth

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| POST | `/auth/login` | Public | `LoginRequest` | 200 |
| POST | `/auth/logout` | Session | — | 200 |
| GET | `/auth/me` | Session | — | 200 |
| POST | `/auth/change-password` | Session | `ChangePasswordRequest` | 200 |
| GET | `/auth/users` | Lead | — | 200 |
| POST | `/auth/users` | Lead | `UserCreate` | 201 |
| GET | `/auth/leads` | Session | — | 200 |
| DELETE | `/auth/users/{user_id}` | Lead | — | 200 |

## Stream

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| GET | `/stream/events` | Session | — | 200 |

## Ai

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| GET | `/ai/status` | Public | — | 200 |
| POST | `/ai/triage` | Session | `object` | 200 |
| POST | `/ai/plan-response` | Session | `object` | 200 |
| POST | `/ai/draft-report` | Session | `object` | 200 |
| POST | `/ai/simulate-outage` | Lead | `Body_toggle_simulate_cloud_outage_api_v1_ai_simulate_outage_post` | 200 |

## Incidents

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| POST | `/incidents` | Session | `IncidentCreate` | 201 |
| GET | `/incidents` | Session | — | 200 |
| GET | `/incidents/metrics` | Session | — | 200 |
| GET | `/incidents/analysts` | Session | — | 200 |
| GET | `/incidents/pending-approvals` | Session | — | 200 |
| GET | `/incidents/{incident_id}` | Session | — | 200 |
| PATCH | `/incidents/{incident_id}` | Session | `IncidentUpdate` | 200 |
| POST | `/incidents/{incident_id}/archive` | Lead | `ArchiveIncidentRequest` | 200 |
| POST | `/incidents/{incident_id}/unarchive` | Lead | — | 200 |
| POST | `/incidents/{incident_id}/analyze` | Session | — | 200 |
| POST | `/incidents/{incident_id}/investigate` | Session | — | 200 |
| GET | `/incidents/{incident_id}/findings` | Session | — | 200 |
| GET | `/incidents/{incident_id}/iocs` | Session | — | 200 |
| GET | `/incidents/{incident_id}/techniques` | Session | — | 200 |
| POST | `/incidents/{incident_id}/techniques` | Session | `IncidentTechniqueCreate` | 201 |
| GET | `/incidents/{incident_id}/timeline` | Session | — | 200 |
| GET | `/incidents/{incident_id}/evidence` | Session | — | 200 |
| POST | `/incidents/{incident_id}/evidence` | Session | `EvidenceCreate` | 201 |
| GET | `/incidents/{incident_id}/response-actions` | Session | — | 200 |
| GET | `/incidents/{incident_id}/compliance` | Session | — | 200 |
| POST | `/incidents/{incident_id}/compliance/assess` | Session | `ComplianceAssessmentRequest` | 200 |
| PATCH | `/incidents/{incident_id}/compliance/awareness-timestamp` | Session | `UpdateAwarenessTimestampRequest` | 200 |
| PATCH | `/incidents/{incident_id}/compliance/review-status` | Session | `UpdateReviewStatusRequest` | 200 |
| PATCH | `/incidents/{incident_id}/compliance/review` | Session | `UpdateReviewStatusRequest` | 200 |
| POST | `/incidents/{incident_id}/verify-chain` | Session | — | 200 |
| POST | `/incidents/{incident_id}/timeline/tamper` | Lead | — | 200 |
| POST | `/incidents/{incident_id}/timeline/repair` | Lead | — | 200 |
| POST | `/incidents/{incident_id}/response-actions/{action_id}/request-approval` | Session | `RequestApprovalRequest` (optional) | 200 |
| POST | `/incidents/{incident_id}/response-actions/{action_id}/approve` | Lead | `ActionDecisionRequest` (optional) | 200 |
| POST | `/incidents/{incident_id}/response-actions/{action_id}/reject` | Lead | `ActionDecisionRequest` (optional) | 200 |
| GET | `/incidents/{incident_id}/attack-graph` | Session | — | 200 |
| GET | `/incidents/{incident_id}/attack-path` | Session | — | 200 |
| POST | `/incidents/{incident_id}/reports` | Session | `ReportCreate` (optional) | 201 |
| GET | `/incidents/{incident_id}/reports` | Session | — | 200 |
| GET | `/incidents/{incident_id}/export/stix` | Session | — | 200 |
| GET | `/incidents/{incident_id}/stix-summary` | Session | — | 200 |

## Reports

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| POST | `/reports` | Session | `ReportCreate` | 201 |
| GET | `/reports` | Session | — | 200 |
| GET | `/reports/{report_id}` | Session | — | 200 |
| GET | `/reports/{report_id}/download` | Session | — | 200 |

## Audit

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| GET | `/audit/logs` | Session | — | 200 |

## Knowledge

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| GET | `/knowledge` | Session | — | 200 |

## Attack

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| GET | `/attack/techniques` | Public | — | 200 |
| GET | `/attack/version` | Public | — | 200 |

## Scenarios

| Method | Path | Access | JSON body | Success |
| --- | --- | --- | --- | --- |
| GET | `/scenarios` | Public | — | 200 |
| GET | `/scenarios/{scenario_id}/preview` | Session | — | 200 |
| POST | `/scenarios/{scenario_id}/load` | Session | — | 200 |
| POST | `/scenarios/flagship-demo` | Session | — | 200 |
| POST | `/scenarios/demo` | Session | — | 200 |
| GET | `/scenarios/public-demo` | Public | — | 200 |
| POST | `/scenarios/public-demo` | Public | — | 200 |
| POST | `/scenarios/{scenario_id}/triage` | Session | — | 200 |
| POST | `/scenarios/{scenario_id}/investigate` | Session | — | 200 |
| POST | `/scenarios/seed` | Session | — | 200 |
