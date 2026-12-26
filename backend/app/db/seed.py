"""Install the project's offline catalog, training material and simulated assets."""

import json
import re
from pathlib import Path

from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models import AttackTechnique, KnowledgeChunk, KnowledgeDocument, KnowledgeSource
from app.repositories.mock_infrastructure_repository import MockInfrastructureRepository
from app.services.rag_service import get_embedding_vector


def validate_technique_structure(item: dict) -> bool:
    return bool(
        re.fullmatch(r"T[0-9]{4}(?:[.][0-9]{3})?", item.get("id", ""))
        and item.get("name")
        and item.get("tactic")
    )


async def seed_techniques(session: AsyncSession) -> int:
    path = Path(settings.DATA_DIR) / "attack/attack_v19.2_techniques.json"
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    rows = snapshot["techniques"]
    if (
        len({t["id"] for t in rows}) != len(rows)
        or len(rows) != snapshot["metadata"]["total_techniques"]
        or not all(map(validate_technique_structure, rows))
    ):
        raise ValueError("Invalid technique reference snapshot.")
    existing = set(await session.scalars(select(AttackTechnique.id)))
    fields = ("id", "name", "tactic", "description", "url", "is_active")
    missing = [{k: t[k] for k in fields} for t in rows if t["id"] not in existing]
    if missing:
        await session.execute(insert(AttackTechnique), missing)
    return len(missing)


def training_documents():
    knowledge_items = [
        {
            "source_name": "NIST_SP_800_61_REV3",
            "version": "Rev. 3 (Initial Public Draft / Final)",
            "description": "Incident Response Recommendations and Considerations for Cybersecurity Risk Management.",
            "url": "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
            "title": "Incident Handling Guidelines - Containment & Eradication",
            "section": "Section 3.3",
            "metadata": {"phase": "CONTAINMENT_ERADICATION_RECOVERY"},
            "content": (
                "Containment strategies must be tailored to the incident type. "
                "For credential compromises affecting sensitive financial data repositories, "
                "immediate host isolation and session token revocation are recommended "
                "prior to forensic preservation."
            ),
        },
        {
            "source_name": "EU_GDPR",
            "version": "Regulation (EU) 2016/679",
            "description": "General Data Protection Regulation statutory breach notification mandates.",
            "url": "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
            "title": "GDPR Article 33 - Notification of a Personal Data Breach to the Supervisory Authority",
            "section": "Article 33",
            "metadata": {
                "phase": "REPORTING_AND_COMPLIANCE",
                "jurisdiction": "EU_GDPR",
                "deadline_hours": 72,
            },
            "content": (
                "In the case of a personal data breach, the controller shall without undue delay and, where feasible, "
                "not later than 72 hours after having become aware of it, notify the personal data breach to the supervisory "
                "authority competent in accordance with Article 55, unless the breach is unlikely to result in a risk to rights and freedoms."
            ),
        },
        {
            "source_name": "EU_GDPR",
            "version": "Regulation (EU) 2016/679",
            "description": "General Data Protection Regulation statutory breach notification mandates.",
            "url": "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
            "title": "GDPR Article 34 - Communication of a Personal Data Breach to the Data Subject",
            "section": "Article 34",
            "metadata": {"phase": "COMMUNICATION", "jurisdiction": "EU_GDPR"},
            "content": (
                "When the personal data breach is likely to result in a high risk to the rights and freedoms of natural persons, "
                "the controller shall communicate the personal data breach to the data subject without undue delay, describing "
                "in clear and plain language the nature of the breach, DPO contact details, and recommended mitigation actions."
            ),
        },
        {
            "source_name": "EU_DORA",
            "version": "Regulation (EU) 2022/2554",
            "description": "Digital Operational Resilience Act for the financial sector.",
            "url": "https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
            "title": "DORA Article 19 - Incident Reporting and Classification for Financial Entities",
            "section": "Article 19",
            "metadata": {"phase": "REGULATORY_REPORTING", "jurisdiction": "EU_DORA"},
            "content": (
                "Financial entities shall submit initial notification of major ICT-related incidents to the competent authority "
                "within 4 hours from classification, followed by an intermediate report within 72 hours, and a final report within "
                "one month once root cause analysis has concluded."
            ),
        },
        {
            "source_name": "BANKING_IR_PLAYBOOK",
            "version": "v3.2",
            "description": "Mock Bank Internal Standard Operating Procedures for Core Banking Security Incidents.",
            "url": "https://bank.internal/security/sop/fin-04",
            "title": "Banking SOP-FIN-04 - Wire Settlement & SWIFT Gateway Containment",
            "section": "SOP-FIN-04",
            "metadata": {"phase": "CONTAINMENT", "criticality": "TIER_1"},
            "content": (
                "Upon detection of anomalous outbound wire transfer patterns or service account token exfiltration, "
                "immediately invoke the Simulated Transaction Queue Freeze, revoke active JWT sessions across the API Gateway, "
                "isolate compromised database servers, and place affected customer accounts into restricted quarantine."
            ),
        },
    ]

    for item in knowledge_items:
        yield item, [(0, item["content"])]
    path = Path(settings.DATA_DIR) / "knowledge/seeded_knowledge.json"
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    n_chunks = 0
    for source in snapshot["sources"]:
        for doc in source["documents"]:
            chunks = [(entry["chunk_index"], entry["content"]) for entry in doc["chunks"]]
            n_chunks += len(chunks)
            yield (
                {
                    "source_name": source["name"],
                    "version": source["version"],
                    "description": source["description"],
                    "url": source["source_url"],
                    "title": doc["title"],
                    "section": doc["section"],
                    "metadata": doc["metadata"],
                },
                chunks,
            )
    if n_chunks != snapshot["total_chunks"]:
        raise ValueError("Incomplete knowledge snapshot.")


async def seed_knowledge(session: AsyncSession) -> dict[str, int]:
    counts = {"knowledge_sources": 0, "knowledge_documents": 0, "knowledge_chunks": 0}
    sources = dict((await session.execute(select(KnowledgeSource.name, KnowledgeSource.id))).all())
    documents = {
        (src, title): key
        for src, title, key in (
            await session.execute(
                select(KnowledgeDocument.source_id, KnowledgeDocument.title, KnowledgeDocument.id)
            )
        ).all()
    }
    known = set(
        (
            await session.execute(select(KnowledgeChunk.document_id, KnowledgeChunk.chunk_index))
        ).all()
    )
    for item, chunks in training_documents():
        name = item["source_name"]
        if name not in sources:
            source = KnowledgeSource(
                name=name,
                version=item["version"],
                description=item["description"],
                source_url=item["url"],
            )
            session.add(source)
            await session.flush()
            sources[name] = source.id
            counts["knowledge_sources"] += 1
        key = (sources[name], item["title"])
        if key not in documents:
            doc = KnowledgeDocument(
                source_id=sources[name],
                title=item["title"],
                section=item["section"],
                document_metadata=json.dumps(item["metadata"]),
            )
            session.add(doc)
            await session.flush()
            documents[key] = doc.id
            counts["knowledge_documents"] += 1
        for index, body in chunks:
            pair = (documents[key], index)
            if pair in known:
                continue
            # Use the same local encoder for indexed text and queries.
            session.add(
                KnowledgeChunk(
                    document_id=documents[key],
                    chunk_index=index,
                    content=body,
                    embedding=get_embedding_vector(body),
                )
            )
            known.add(pair)
            counts["knowledge_chunks"] += 1
    return counts


async def seed_database(session: AsyncSession) -> dict[str, int]:
    """Add missing records atomically. Never replace a user, case or simulation state."""
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        await session.execute(text("SELECT pg_advisory_xact_lock(721003)"))
    elif dialect == "sqlite" and not session.in_transaction():
        await session.execute(text("BEGIN IMMEDIATE"))
    techniques = await seed_techniques(session)
    assets, accounts = await MockInfrastructureRepository(session).ensure_default_infrastructure()
    counts = await seed_knowledge(session)
    await session.commit()
    return {
        "users": 0,
        "attack_techniques": techniques,
        "mock_infrastructure_assets": assets,
        "mock_infrastructure_accounts": accounts,
        "mock_bank_assets": assets,
        "mock_bank_accounts": accounts,
        **counts,
    }
