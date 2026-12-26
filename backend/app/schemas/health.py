"""Health and readiness response schemas."""

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Liveness probe response model."""

    status: str = Field(default="healthy", description="Service health status")
    service: str = Field(default="packetpatrol-api", description="Service identifier")
    version: str = Field(default="0.1.0", description="API version")
    environment: str = Field(default="development", description="Deployment environment")
    timestamp: str = Field(..., description="UTC ISO8601 timestamp")
    ai_provider: str = Field(default="demo", description="Active AI provider mode")
    ai_model: str = Field(default="Deterministic Offline Engine", description="Active AI model identifier")


class ReadyResponse(BaseModel):
    """Readiness probe response model."""

    status: str = Field(default="ready", description="Overall readiness status")
    service: str = Field(default="packetpatrol-api", description="Service identifier")
    database_engine: str = "unknown"
    database: str = Field(default="configured", description="Database subsystem status")
    storage: str = Field(default="accessible", description="Artifact storage subsystem status")
    timestamp: str = Field(..., description="UTC ISO8601 timestamp")
