"""Tests for health and readiness endpoints."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint():
    """Verify /api/v1/health returns 200 and valid schema."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "packetpatrol-api"
    assert "version" in data
    assert "timestamp" in data
    assert "ai_provider" in data
    assert "ai_model" in data


def test_ready_endpoint():
    """Verify /api/v1/ready returns 200 and readiness status."""
    response = client.get("/api/v1/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] in ["ready", "degraded"]
    assert data["service"] == "packetpatrol-api"
    assert "database" in data
    assert "storage" in data
    assert "timestamp" in data


def test_root_redirect():
    """Verify root / redirects to /docs."""
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/docs"


def test_top_level_health_redirect():
    """Verify top-level /health redirects to /api/v1/health."""
    response = client.get("/health", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/api/v1/health"
