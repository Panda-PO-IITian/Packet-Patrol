"""Comprehensive tests for database models, migrations, relationships, pgvector, and seeding."""

import asyncio
import contextlib
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base_class import Base
from app.models import (
    IOC,
    ActionApproval,
    AttackTechnique,
    ComplianceAssessment,
    Evidence,
    Finding,
    Incident,
    IncidentEvent,
    IncidentTechnique,
    KnowledgeChunk,
    KnowledgeDocument,
    KnowledgeSource,
    MockBankAccount,
    MockBankAsset,
    MockBankEvent,
    Report,
    ResponseAction,
    User,
)

from .operators import seed_test_accounts

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@contextlib.asynccontextmanager
async def get_test_session():
    """Provides a fresh isolated test database session with all tables created."""
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_maker() as session:
        try:
            yield session
        finally:
            await session.close()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


def test_user_persistence():
    """Verify User model creation and query."""

    async def _run():
        async with get_test_session() as session:
            user = User(
                username="sec_analyst_test",
                email="analyst@bank.internal",
                full_name="Alex Vance",
                role="ANALYST",
                is_active=True,
            )
            session.add(user)
            await session.commit()

            result = await session.execute(select(User).where(User.username == "sec_analyst_test"))
            fetched = result.scalar_one()
            assert fetched is not None
            assert fetched.email == "analyst@bank.internal"
            assert fetched.role == "ANALYST"
            assert fetched.is_active is True
            assert isinstance(fetched.id, uuid.UUID)

    asyncio.run(_run())


def test_incident_and_relationships():
    """Verify Incident creation with cascade relationships across all investigation artifacts."""

    async def _run():
        async with get_test_session() as session:
            now = datetime.now(UTC)
            incident = Incident(
                title="Unauthorized Export of Sensitive Financial Records",
                description="Analyst alert: mass download from internal customer database.",
                raw_input='{"alert_id": "SIEM-9921", "source": "API_GATEWAY"}',
                incident_type="DATA_EXFILTRATION",
                severity="HIGH",
                status="INVESTIGATING",
                challenge_nist_phase="DETECTION_AND_ANALYSIS",
                awareness_timestamp=now,
                owner="c_harris",
            )
            session.add(incident)
            await session.flush()

            # 1. Add IncidentEvent (Tamper-evident hash chain event)
            event = IncidentEvent(
                incident_id=incident.id,
                sequence_number=1,
                event_timestamp=now,
                event_type="INTAKE",
                description="Incident created from SIEM alert",
                canonical_payload='{"action": "INTAKE", "timestamp": "' + now.isoformat() + '"}',
                previous_hash="0" * 64,
                current_hash="a" * 64,
            )
            session.add(event)

            # 2. Add Finding
            finding = Finding(
                incident_id=incident.id,
                finding_type="EVIDENCE",
                category="AUTHENTICATION",
                title="Unusual IP Auth",
                description="Log confirms auth from 198.51.100.42 without MFA challenge.",
                confidence=1.0,
                source_reference="auth.log:line421",
            )
            session.add(finding)

            # 3. Add Evidence
            evidence = Evidence(
                incident_id=incident.id,
                filename="auth_audit_20260928.log",
                type="LOG_FILE",
                description="Authentication logs from core auth server",
                source="auth-server-01",
                collected_by="c_harris",
                collected_at=now,
                size=102450,
                sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                storage_reference="/storage/auth_audit_20260928.log",
                integrity_status="VERIFIED",
            )
            session.add(evidence)

            # 4. Add IOC
            ioc = IOC(
                incident_id=incident.id,
                ioc_type="IP",
                value="198.51.100.42",
                context="External IP observed performing credential stuffing",
                is_malicious=True,
            )
            session.add(ioc)

            # 5. Add ATT&CK Technique & Mapping
            tech = AttackTechnique(
                id="T1078.004",
                name="Valid Accounts: Cloud Accounts",
                tactic="Defense Evasion",
                description="Abuse of cloud credentials",
            )
            session.add(tech)
            await session.flush()

            inc_tech = IncidentTechnique(
                incident_id=incident.id,
                technique_id=tech.id,
                confidence="CONFIRMED",
                rationale="Account c_harris credentials utilized from unrecognized IP address.",
            )
            session.add(inc_tech)

            # 6. Add Response Action & Human Approval
            action = ResponseAction(
                incident_id=incident.id,
                action="REVOKE_USER_SESSIONS",
                why="Terminate compromised active session tokens",
                evidence="Observed anomalous session token reuse",
                inference="Adversary has compromised JWT session bearer token",
                risk="LOW",
                priority=1,
                nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
                attack_technique="T1078.004",
                source="AI_ORCHESTRATOR",
                confidence=0.98,
                approval_required=True,
                status="PENDING",
            )
            session.add(action)
            await session.flush()

            approval = ActionApproval(
                action_id=action.id,
                decision="APPROVED",
                approver="m_vance",
                comment="Approved for immediate containment. Synthetic environment only.",
            )
            session.add(approval)

            # 7. Add Compliance Assessment (GDPR 72-Hour Rule)
            compliance = ComplianceAssessment(
                incident_id=incident.id,
                framework="GDPR_ARTICLE_33",
                requires_notification=True,
                rationale="Breach involves 2,450 customer PII records with financial balance info.",
                awareness_timestamp=now,
                deadline_timestamp=datetime.fromtimestamp(now.timestamp() + 72 * 3600, tz=UTC),
                regulatory_authority="Data Protection Commission",
                status="WITHIN_WINDOW",
            )
            session.add(compliance)

            # 8. Add Report
            report = Report(
                incident_id=incident.id,
                title="Incident IR-2026-0928 Final Audit Report",
                report_type="FULL_AUDIT",
                file_path="/storage/reports/IR-2026-0928.pdf",
                sha256="c8913919e13d980bf1d21a9809930f7194639e31d2798f09919f2d1e2e1a39f1",
                generated_by="ReportLab Engine v4.2",
                verification_seal="VALID",
            )
            session.add(report)

            # Commit all
            await session.commit()

            # Query back and verify relationships
            result = await session.execute(select(Incident).where(Incident.id == incident.id))
            fetched_incident = result.scalar_one()
            assert fetched_incident.title == "Unauthorized Export of Sensitive Financial Records"
            assert len(fetched_incident.events) == 1
            assert fetched_incident.events[0].sequence_number == 1
            assert len(fetched_incident.findings) == 1
            assert fetched_incident.findings[0].finding_type == "EVIDENCE"
            assert len(fetched_incident.evidence) == 1
            assert fetched_incident.evidence[0].sha256.startswith("e3b0c442")
            assert len(fetched_incident.iocs) == 1
            assert fetched_incident.iocs[0].value == "198.51.100.42"
            assert len(fetched_incident.incident_techniques) == 1
            assert fetched_incident.incident_techniques[0].technique_id == "T1078.004"
            assert len(fetched_incident.response_actions) == 1
            assert len(fetched_incident.response_actions[0].approvals) == 1
            assert fetched_incident.response_actions[0].approvals[0].decision == "APPROVED"
            assert len(fetched_incident.compliance_assessments) == 1
            assert fetched_incident.compliance_assessments[0].requires_notification is True
            assert len(fetched_incident.reports) == 1

    asyncio.run(_run())


def test_pgvector_embedding_column():
    """Verify SafeVector / pgvector column correctly persists 384-dimensional dense vectors."""

    async def _run():
        async with get_test_session() as session:
            source = KnowledgeSource(
                name="TEST_KNOWLEDGE_BASE",
                version="1.0",
                description="Unit test knowledge source",
            )
            session.add(source)
            await session.flush()

            doc = KnowledgeDocument(
                source_id=source.id,
                title="Testing Embeddings",
                section="1.1",
            )
            session.add(doc)
            await session.flush()

            # 384-dimensional embedding vector
            embedding_vector = [0.12345] * 384
            chunk = KnowledgeChunk(
                document_id=doc.id,
                chunk_index=0,
                content="Testing vector storage and dimensional integrity.",
                embedding=embedding_vector,
            )
            session.add(chunk)
            await session.commit()

            # Query back
            result = await session.execute(
                select(KnowledgeChunk).where(KnowledgeChunk.id == chunk.id)
            )
            fetched_chunk = result.scalar_one()
            assert fetched_chunk is not None
            assert len(fetched_chunk.embedding) == 384
            assert round(fetched_chunk.embedding[0], 4) == 0.1235

    asyncio.run(_run())


def test_mock_bank_models():
    """Verify synthetic Mock Bank assets, accounts, and security events."""

    async def _run():
        async with get_test_session() as session:
            asset = MockBankAsset(
                asset_name="core-customer-db-01",
                asset_type="DATABASE",
                ip_address="10.100.4.15",
                status="ONLINE",
                risk_level="HIGH",
            )
            session.add(asset)
            await session.flush()

            account = MockBankAccount(
                account_number="ACCT-9824-1102",
                customer_name="Hans Gruber",
                email="h.gruber@example.com",
                balance=452300.50,
                currency="EUR",
                account_status="ACTIVE",
            )
            session.add(account)
            await session.flush()

            event = MockBankEvent(
                asset_id=asset.id,
                account_id=account.id,
                event_type="LOGIN_SUCCESS",
                details="Authentication from unusual subnet",
                source_ip="198.51.100.42",
                target_resource="/api/v1/customers/export",
                is_suspicious=True,
            )
            session.add(event)
            await session.commit()

            result = await session.execute(
                select(MockBankAsset).where(MockBankAsset.asset_name == "core-customer-db-01")
            )
            fetched_asset = result.scalar_one()
            assert fetched_asset.status == "ONLINE"
            assert len(fetched_asset.events) == 1
            assert fetched_asset.events[0].is_suspicious is True

    asyncio.run(_run())


def test_database_seeding():
    """Verify the seed_database function populates all required foundation records."""

    async def _run():
        async with get_test_session() as session:
            counts = await seed_test_accounts(session)
            assert counts["users"] >= 3
            assert counts["attack_techniques"] >= 5
            assert counts["mock_bank_assets"] >= 4
            assert counts["mock_bank_accounts"] >= 3
            assert counts["knowledge_sources"] >= 1

            # Verify seeded user exists
            user_res = await session.execute(select(User).where(User.username == "claire.harris"))
            assert user_res.scalar_one_or_none() is not None

            # Verify seeded ATT&CK technique exists
            tech_res = await session.execute(
                select(AttackTechnique).where(AttackTechnique.id == "T1078.004")
            )
            assert tech_res.scalar_one_or_none() is not None

            # Verify idempotency (running seed again does not duplicate)
            second_counts = await seed_test_accounts(session)
            assert second_counts["users"] == 0
            assert second_counts["attack_techniques"] == 0

    asyncio.run(_run())


def test_restart_persistence(tmp_path):
    """Verify persistent database survives engine restart and preserves state."""

    async def _run():
        db_file = tmp_path / "persistent_test.db"
        file_db_url = f"sqlite+aiosqlite:///{db_file}"

        # Session 1: Create and write
        engine1 = create_async_engine(file_db_url, echo=False)
        async with engine1.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        session_maker1 = async_sessionmaker(
            bind=engine1, class_=AsyncSession, expire_on_commit=False
        )
        async with session_maker1() as session:
            user = User(
                username="persistent_analyst",
                email="p_analyst@bank.internal",
                full_name="Persistent User",
                role="ANALYST",
            )
            session.add(user)
            await session.commit()

        # Shut down engine 1
        await engine1.dispose()

        # Session 2: Re-open engine on same database file
        engine2 = create_async_engine(file_db_url, echo=False)
        session_maker2 = async_sessionmaker(
            bind=engine2, class_=AsyncSession, expire_on_commit=False
        )
        async with session_maker2() as session:
            result = await session.execute(
                select(User).where(User.username == "persistent_analyst")
            )
            fetched = result.scalar_one_or_none()
            assert fetched is not None
            assert fetched.full_name == "Persistent User"

        await engine2.dispose()

    asyncio.run(_run())
