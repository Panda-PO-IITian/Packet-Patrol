from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.incident import Incident
from app.models.investigation import IOC
from app.models.knowledge import KnowledgeChunk, KnowledgeDocument, KnowledgeSource
from app.services.attack_graph_service import AttackGraphService
from app.services.rag_service import (
    EMBEDDING_DIMENSION,
    RAGService,
    cosine_similarity,
    get_embedding_vector,
)

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture
async def test_session():
    engine = create_async_engine(
        TEST_DATABASE_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with session_factory() as session:
        yield session

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture
async def client(test_session: AsyncSession):
    async def override_get_db():
        yield test_session

    app.dependency_overrides[get_db_session] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


def test_embedding_vector_dimension_is_strictly_384():
    sample_text = "NIST SP 800-61 Rev. 3 incident handling guidelines for credential compromise."
    vector = get_embedding_vector(sample_text)
    assert len(vector) == 384
    assert len(vector) == EMBEDDING_DIMENSION
    assert all(isinstance(x, (float, int)) for x in vector)


def test_cosine_similarity_calculation():
    v1 = [1.0] + [0.0] * 383
    v2 = [1.0] + [0.0] * 383
    v3 = [0.0, 1.0] + [0.0] * 382

    assert round(cosine_similarity(v1, v2), 4) == 1.0
    assert round(cosine_similarity(v1, v3), 4) == 0.0


@pytest.mark.asyncio
async def test_rag_retrieval_and_provenance_metadata(test_session: AsyncSession):
    src = KnowledgeSource(
        id=uuid.uuid4(),
        name="NIST_SP_800_61_REV3",
        version="Rev. 3",
        description="NIST Guidance",
        source_url="https://csrc.nist.gov",
        created_at=datetime.now(UTC),
    )
    test_session.add(src)
    await test_session.flush()

    doc = KnowledgeDocument(
        id=uuid.uuid4(),
        source_id=src.id,
        title="Containment Strategies for Banking Credentials",
        section="Section 3.3",
        document_metadata='{"phase": "Containment", "framework": "NIST"}',
        created_at=datetime.now(UTC),
    )
    test_session.add(doc)
    await test_session.flush()

    vector = get_embedding_vector("Containment actions for credential compromise and host isolation.")
    chunk = KnowledgeChunk(
        id=uuid.uuid4(),
        document_id=doc.id,
        chunk_index=0,
        content="Isolate host servers and revoke OAuth tokens when credential compromise is detected.",
        embedding=vector,
        created_at=datetime.now(UTC),
    )
    test_session.add(chunk)
    await test_session.commit()

    rag_service = RAGService(test_session)
    results = await rag_service.retrieve("host isolation for compromised credentials", limit=3)

    assert len(results) >= 1
    citation = results[0]
    assert citation["source_id"] == str(src.id)
    assert citation["document_id"] == str(doc.id)
    assert citation["chunk_id"] == str(chunk.id)
    assert citation["title"] == "Containment Strategies for Banking Credentials"
    assert citation["framework"] == "NIST_SP_800_61_REV3"
    assert citation["version"] == "Rev. 3"
    assert citation["section"] == "Section 3.3"
    assert citation["retrieval_metadata"]["embedding_dimension"] == 384
    assert citation["similarity_score"] > 0.0


@pytest.mark.asyncio
async def test_attack_graph_service_and_evidence_differentiation(test_session: AsyncSession):
    inc = Incident(
        id=uuid.uuid4(),
        title="Attack Graph Correlation Incident",
        description="Testing graph node and edge construction",
        raw_input="alert",
        incident_type="CREDENTIAL_COMPROMISE",
        severity="CRITICAL",
        status="INVESTIGATING",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)

    ioc_ip = IOC(
        id=uuid.uuid4(),
        incident_id=inc.id,
        ioc_type="IP",
        value="198.51.100.45",
        context="TEST-NET-2 adversary address",
        is_malicious=True,
    )
    ioc_user = IOC(
        id=uuid.uuid4(),
        incident_id=inc.id,
        ioc_type="USER_ACCOUNT",
        value="svc_db_replication",
        context="Service account targeted in credential spray",
        is_malicious=True,
    )
    test_session.add_all([ioc_ip, ioc_user])
    await test_session.commit()

    graph_service = AttackGraphService(test_session)
    graph = await graph_service.build_attack_graph(inc.id)

    assert graph.incident_id == inc.id
    assert len(graph.nodes) >= 4
    assert len(graph.edges) >= 3

    evidence_types = [n.data.get("evidence_type") for n in graph.nodes]
    assert "DIRECT_EVIDENCE" in evidence_types
    assert "DERIVED_RELATIONSHIP" in evidence_types

    edge_labels = [e.label for e in graph.edges]
    assert any("[DIRECT EVIDENCE]" in str(lbl) for lbl in edge_labels)
    assert any("[DERIVED RELATIONSHIP]" in str(lbl) for lbl in edge_labels)
    assert len(graph.kill_chain_stages) >= 4


@pytest.mark.asyncio
async def test_attack_path_api_endpoint(client: AsyncClient, test_session: AsyncSession):
    inc = Incident(
        id=uuid.uuid4(),
        title="Attack Path Endpoint Test",
        description="Testing endpoint response",
        raw_input="alert",
        incident_type="CREDENTIAL_COMPROMISE",
        severity="HIGH",
        status="INVESTIGATING",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)
    await test_session.commit()

    res = await client.get(f"/api/v1/incidents/{inc.id}/attack-path")
    assert res.status_code == 200
    data = res.json()
    assert "nodes" in data
    assert "edges" in data
    assert "attack_path_summary" in data
    assert len(data["nodes"]) >= 4


@pytest.mark.asyncio
async def test_attack_path_empty_before_investigation(client: AsyncClient, test_session: AsyncSession):
    inc = Incident(
        id=uuid.uuid4(),
        title="Uninvestigated Security Alert",
        description="Newly ingested security incident awaiting investigation",
        raw_input="raw siem log",
        incident_type="CREDENTIAL_COMPROMISE",
        severity="HIGH",
        status="NEW",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)
    await test_session.commit()

    # 1. Before investigation: should return empty nodes and edges
    res = await client.get(f"/api/v1/incidents/{inc.id}/attack-path")
    assert res.status_code == 200
    data = res.json()
    assert data["nodes"] == []
    assert data["edges"] == []
    assert "requires deep investigation" in data["attack_path_summary"]
