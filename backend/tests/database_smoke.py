"""Integration run for a disposable empty CI database. Leaves synthetic rows in place."""

import asyncio
import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, inspect, select, text

from app.core.config import settings
from app.db.bootstrap import create_first_lead
from app.db.initialize import REFERENCE, initialize
from app.db.session import async_session_maker, engine
from app.main import app
from app.models import Base
from app.schemas.auth import UserCreate


async def provision(password):
    try:
        async with async_session_maker() as session:
            await create_first_lead(
                session,
                UserCreate(
                    username="fixture.lead",
                    email="lead@example.invalid",
                    full_name="Example Lead",
                    password=password,
                ),
            )
    finally:
        await engine.dispose()


def run():
    if (
        settings.ENVIRONMENT != "test"
        or settings.AI_PROVIDER != "demo"
        or os.getenv("PACKETPATROL_DISPOSABLE_DB") != "yes"
        or not os.getenv("DATABASE_URL")
    ):
        raise SystemExit("Use test mode, demo analysis and an explicit disposable database.")
    db = create_engine(settings.sync_database, hide_parameters=True)
    if inspect(db).get_table_names():
        raise SystemExit("The integration run requires an empty database.")

    def counts():
        with db.connect() as conn:
            return {
                table.name: conn.scalar(select(func.count()).select_from(table))
                for table in Base.metadata.sorted_tables
            }

    initialize(fresh=True)
    first = counts()
    assert not any(value for name, value in first.items() if name not in REFERENCE)
    assert first["attack_techniques"] == 697 and first["knowledge_chunks"] == 20
    assert first["mock_infrastructure_accounts"] == 3 and first["mock_infrastructure_assets"] == 4
    assert any(
        k["constrained_columns"] == ["assigned_user_id"]
        for k in inspect(db).get_foreign_keys("incidents")
    )
    if db.dialect.name == "postgresql":
        with db.connect() as conn:
            print(
                "pgvector",
                conn.scalar(text("SELECT extversion FROM pg_extension WHERE extname='vector'")),
            )
            assert (
                conn.scalar(text("SELECT min(vector_dims(embedding)) FROM knowledge_chunks")) == 384
            )
    assert not any(initialize(fresh=True).values())
    with TestClient(app) as client:
        assert client.get("/api/v1/ready").json()["status"] == "ready"
        assert len(client.get("/api/v1/scenarios").json()) == 19
        demo = client.get("/api/v1/scenarios/public-demo").json()
        assert demo["is_demo"] and demo["read_only"]
    assert counts() == first
    print("Verified empty workspaces, reference data and read-only demo.", flush=True)
    password = secrets.token_urlsafe(24)
    asyncio.run(provision(password))
    with TestClient(app) as client:
        login = client.post(
            "/api/v1/auth/login", json={"username": "fixture.lead", "password": password}
        )
        assert login.status_code == 200
        headers = {"Authorization": "Bearer " + login.json()["access_token"]}
        citations = client.get("/api/v1/knowledge?q=credential", headers=headers)
        assert citations.status_code == 200 and citations.json()
        created = client.post(
            "/api/v1/incidents",
            headers=headers,
            json={
                "title": "Synthetic example",
                "raw_input": "Demonstration case for storage verification.",
            },
        )
        assert created.status_code == 201
        key = created.json()["id"]
        report = client.post(
            "/api/v1/reports",
            headers=headers,
            json={"incident_id": key, "title": "Synthetic report"},
        )
        assert report.status_code == 201
        url = report.json()["download_url"]
    before = counts()
    try:
        initialize(fresh=True)
    except RuntimeError as err:
        assert "No reset" in str(err)
    else:
        raise AssertionError("Fresh mode accepted an existing workspace")
    assert not any(initialize().values())
    with TestClient(app) as client:
        assert client.get("/api/v1/incidents/" + key, headers=headers).status_code == 200
        assert client.get(url, headers=headers).content.startswith(b"%PDF-")
        assert "Synthetic example" not in client.get("/api/v1/scenarios/public-demo").text
    assert counts() == before
    db.dispose()
    print("Verified sign-in, knowledge search, incident, PDF and restart persistence.", flush=True)


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        settings.STORAGE_DIR = str(Path(folder) / "storage")
        run()
