"""Tests for simulation scenario catalog and provisioning endpoints."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_get_scenarios_catalog():
    """Verify GET /api/v1/scenarios returns all 19 enterprise simulation scenarios."""
    response = client.get("/api/v1/scenarios")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) == 19

    keys = [s["scenario_key"] for s in data]
    assert len(keys) == len(set(keys)), "Scenario keys must be unique"
    assert "credential_compromise_data_exposure" in keys
    assert "ransomware" in keys

    # Validate schema of each scenario
    for s in data:
        assert "id" in s
        assert "scenario_key" in s
        assert "title" in s
        assert "category" in s
        assert "severity" in s
        assert "incident_type" in s
        assert "threat_vector" in s
        assert "description" in s
        assert "mitre_techniques" in s
        assert isinstance(s["mitre_techniques"], list)
        assert len(s["mitre_techniques"]) > 0
        assert "triggers_gdpr" in s
        assert isinstance(s["triggers_gdpr"], bool)
        assert "recommended_action" in s


def test_load_specific_scenario():
    """Verify POST /api/v1/scenarios/{scenario_id}/load returns stateless snapshot without creating DB rows."""
    response = client.post("/api/v1/scenarios/ransomware/load")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "SIMULATION"
    assert "Ransomware" in data["title"]
    assert data["incident_type"] == "RANSOMWARE"
    assert data["severity"] == "CRITICAL"
    assert data["is_demo"] is False
    assert len(data["evidence"]) >= 1
    assert "sha256" in data["evidence"][0]
    assert len(data["timeline"]) >= 4
    assert len(data["response_actions"]) >= 2
    assert "SIMULATED ACTION" in data["simulation_disclaimer"]

    # Verify no real incident was created in database
    sim_id = data["id"]
    inc_res = client.get(f"/api/v1/incidents/{sim_id}")
    assert inc_res.status_code in (404, 422)



def test_flagship_demo_backward_compatibility():
    """Verify existing /api/v1/scenarios/demo endpoint returns stateless Flagship demo snapshot."""
    response = client.post("/api/v1/scenarios/demo")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "SIMULATION"
    assert "Credential" in data["title"]
    assert data["scenario_key"] == "credential_compromise_data_exposure"
    assert "SIMULATED ACTION" in data["simulation_disclaimer"]

