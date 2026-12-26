# How Packet Patrol handles an incident

[Overview](../README.md) · [API guide](api.md) · [Database setup](database.md)

The React client offers two ways to explore an alert. The **scenario workbench** builds a simulated case from a template. The **operator workspace** records an incident, its evidence and subsequent decisions. They share visual components, but only the second path creates a case in the incident queue.

## Data flow

```mermaid
flowchart TD
    UI["React dashboard"] -->|HTTP| API["FastAPI"]
    API -->|Public demo| Templates["Synthetic scenario catalog"]
    API -->|Bearer session| Access["Role and case access checks"]
    Access --> Services["Incident services"]
    Services --> Data["SQLAlchemy"]
    Data --> DB[("SQLite or PostgreSQL")]
    Services --> Private["Private evidence and PDF files"]
    Services --> Analysis["Analysis provider"]
    Analysis --> Local["Local demo engine"]
    Analysis -. Optional .-> Gemini["Gemini"]
    Services --> Events["Event queues"]
    Events -->|Authenticated event stream| UI
```

- The public demo renders a snapshot of a fictional case. It does not query the operator directory or the real incident queue. The signed-in scenario workbench also keeps rehearsal actions separate from saved response approvals.
- A saved case has a server-side owner and assignment. Protected routes check the session, account status and first-login password requirement before granting workspace access. Leads can reassign cases and review requests. Analysts work within their assigned scope.
- The browser sends the token in an authorization header, including for live events. The server stores a digest of the token. Events prompt the dashboard to refresh its queries. The database remains the record of activity.
- PostgreSQL stores 384-dimensional vectors using pgvector. SQLite stores the same features as JSON text. The current retrieval service computes cosine similarity over the loaded passages in Python. The offline encoder uses deterministic token features.
- The optional Gemini provider receives analysis inputs. The local engine supports a keyless demo and provides fallback when a provider call fails. Use synthetic inputs for demonstrations.

## Approval and evidence

```mermaid
sequenceDiagram
    participant A as Analyst
    participant API as Case API
    participant L as Lead
    participant S as Simulation
    A->>API: Save an alert and request analysis
    API-->>A: Findings and proposed actions
    A->>API: Request approval for one action
    L->>API: Review the pending request
    alt Approve
        API->>API: Check role and prevent self-approval
        API->>S: Apply the action to mock assets
        S-->>API: Return the simulated outcome
    else Reject
        L->>API: Record rejection
    end
    API-->>A: Refresh case and timeline
```

A lead who requests an action needs another lead to approve it. Simulated containment changes mock records only. A review clock helps participants track elapsed time during the exercise. Human reviewers decide what to do in a real incident.

The timeline links each event to the preceding event hash. Verification checks the stored links and returns the first detected break. The application also calculates individual evidence and PDF digests. A matching digest checks consistency with the recorded copy. It cannot establish the truth of the original observation or provide independent proof of custody.

## Code map

| Responsibility | Start here |
| --- | --- |
| Client routes and session restoration | [App.tsx](../frontend/src/App.tsx) and [AuthContext.tsx](../frontend/src/context/AuthContext.tsx) |
| HTTP client and live updates | [api.ts](../frontend/src/lib/api.ts) and [useEventStream.ts](../frontend/src/lib/useEventStream.ts) |
| Route registration and authorization | [router.py](../backend/app/api/v1/router.py) and [deps.py](../backend/app/api/deps.py) |
| Scenario templates | [scenarios_service.py](../backend/app/services/scenarios_service.py) |
| Incident lifecycle | [incident_service.py](../backend/app/services/incident_service.py) and [incidents.py](../backend/app/api/v1/endpoints/incidents.py) |
| Analysis and retrieval | [orchestrator.py](../backend/app/ai/orchestrator.py) and [rag_service.py](../backend/app/services/rag_service.py) |
| Timeline and reports | [hash_chain_service.py](../backend/app/services/hash_chain_service.py) and [report_service.py](../backend/app/services/report_service.py) |
| Schema and initialization | [Migrations](../backend/migrations/versions/) and [initialize.py](../backend/app/db/initialize.py) |
