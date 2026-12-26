"""Central API v1 router mounting all modular endpoints."""

from fastapi import APIRouter

from app.api.v1.endpoints import (
    ai,
    attack,
    audit,
    auth,
    health,
    incidents,
    knowledge,
    reports,
    scenarios,
    stream,
)

api_router = APIRouter()

# Health and liveness probes
api_router.include_router(health.router, tags=["Health"])

# Authentication and RBAC
api_router.include_router(auth.router, prefix="/auth", tags=["Auth & RBAC"])

# Real-time Server-Sent Events stream
api_router.include_router(stream.router, prefix="/stream", tags=["Event Stream"])

# AI Orchestrator capabilities and transparent status
api_router.include_router(ai.router, prefix="/ai", tags=["AI Orchestrator"])

# Incidents lifecycle and commands
api_router.include_router(incidents.router, prefix="/incidents", tags=["Incidents"])

# Audit Reports
api_router.include_router(reports.router, prefix="/reports", tags=["Reports"])

# System Audit Logs
api_router.include_router(audit.router, prefix="/audit", tags=["Audit"])

# Knowledge base
api_router.include_router(knowledge.router, prefix="/knowledge", tags=["Knowledge"])

# MITRE ATT&CK standards
api_router.include_router(attack.router, prefix="/attack", tags=["MITRE ATT&CK"])

# Seed scenarios
api_router.include_router(scenarios.router, prefix="/scenarios", tags=["Scenarios"])
