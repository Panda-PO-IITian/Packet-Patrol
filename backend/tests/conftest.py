import sys
from pathlib import Path

import pytest

# Ensure both backend and project root are in sys.path for test discovery and scripts import
backend_dir = Path(__file__).resolve().parent.parent
project_root = backend_dir.parent
for p in [str(backend_dir), str(project_root)]:
    if p not in sys.path:
        sys.path.insert(0, p)

from app.core.config import settings  # noqa: E402


@pytest.fixture(autouse=True)
def force_demo_mode_in_tests(monkeypatch):
    """Ensures all automated test runs use the fast deterministic offline Demo provider by default."""
    monkeypatch.setattr(settings, "AI_PROVIDER", "demo")


@pytest.fixture(autouse=True)
def auto_auth_for_legacy_tests(request):
    """
    For legacy tests written prior to the two-role authentication system,
    provides a default authenticated operator (SOC/IR Lead) so domain tests
    (GDPR, PDF generation, STIX, ATT&CK) run smoothly without altering production endpoints.
    Explicit auth, workspace isolation, and AI security tests bypass this fixture.
    """
    mod_name = getattr(request.module, "__name__", "")
    if any(
        x in mod_name
        for x in (
            "test_auth",
            "test_workspace_isolation",
            "test_enterprise_hardening",
            "test_ai_orchestrator",
        )
    ):
        yield
        return

    from app.api.deps import get_current_user
    from app.main import app
    from app.models.user import User

    mock_lead = User(
        username="marcus.vance",
        full_name="Marcus Vance",
        role="LEAD",
        is_active=True,
        must_change_password=False,
    )

    async def override_user():
        return mock_lead

    app.dependency_overrides[get_current_user] = override_user
    yield
    app.dependency_overrides.pop(get_current_user, None)


@pytest.fixture(autouse=True)
def isolate_test_settings(monkeypatch, tmp_path):
    """Keep generated artifacts and login counters separate across tests."""
    from app.core import security
    from app.core.throttle import login_guard

    monkeypatch.setattr(security, "ITERATIONS", 10000)
    monkeypatch.setattr(settings, "STORAGE_DIR", str(tmp_path / "storage"))
    monkeypatch.setattr(settings, "ENVIRONMENT", "test")
    login_guard.windows.clear()
    yield
    login_guard.windows.clear()
