"""Health and readiness check endpoints."""

import os
from datetime import UTC, datetime

from fastapi import APIRouter, status

from app.core.config import settings
from app.schemas.health import HealthResponse, ReadyResponse

router = APIRouter()


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Service Health Check",
    description="Returns current service health, environment, and AI provider status.",
)
async def get_health() -> HealthResponse:
    """Liveness probe endpoint."""
    return HealthResponse(
        status="healthy",
        service="packetpatrol-api",
        version=settings.VERSION,
        environment=settings.ENVIRONMENT,
        timestamp=datetime.now(UTC).isoformat(),
        ai_provider=settings.AI_PROVIDER,
        ai_model=settings.GEMINI_MODEL if settings.AI_PROVIDER == "gemini" else "Deterministic SOC Rule Engine",
    )


@router.get(
    "/ready",
    response_model=ReadyResponse,
    status_code=status.HTTP_200_OK,
    summary="Service Readiness Check",
    description="Validates subsystem readiness including storage directory accessibility and database connectivity.",
)
async def get_ready() -> ReadyResponse:
    """Readiness probe endpoint."""
    storage_accessible = False
    try:
        os.makedirs(settings.STORAGE_DIR, exist_ok=True)
        storage_accessible = os.access(settings.STORAGE_DIR, os.W_OK)
    except Exception:
        storage_accessible = False

    storage_status = "accessible" if storage_accessible else "inaccessible"

    db_connected = False
    try:
        from sqlalchemy import text

        from app.db.session import engine

        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        db_connected = True
    except Exception:
        db_connected = False

    db_status = "connected" if db_connected else "unreachable"
    is_ready = storage_accessible and db_connected

    return ReadyResponse(
        status="ready" if is_ready else "degraded",
        service="packetpatrol-api",
        database_engine=settings.database.get_backend_name(),
        database=db_status,
        storage=storage_status,
        timestamp=datetime.now(UTC).isoformat(),
    )
