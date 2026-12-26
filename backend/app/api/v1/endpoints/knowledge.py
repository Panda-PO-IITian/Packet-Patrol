"""Knowledge base API endpoints for regulatory frameworks, SOPs, and dense RAG retrieval."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import get_current_user
from app.db.session import get_db_session
from app.models.knowledge import KnowledgeChunk, KnowledgeDocument
from app.repositories.knowledge_repository import KnowledgeRepository
from app.services.rag_service import RAGService

router = APIRouter(dependencies=[Depends(get_current_user)])


@router.get("")
async def list_or_search_knowledge(
    q: str | None = Query(None, description="Semantic or keyword query for dense RAG retrieval"),
    limit: int = Query(10, ge=1, le=50),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Retrieve knowledge base items or execute 384-dimensional dense vector RAG search
    across NIST SP 800-61, MITRE ATT&CK, and enterprise response playbooks.
    """
    if q and q.strip():
        rag = RAGService(session)
        citations = await rag.retrieve(query=q.strip(), limit=limit)
        return [
            {
                "id": c["chunk_id"],
                "title": c["title"],
                "framework": c["framework"],
                "category": c.get("section", "PROCEDURE"),
                "content": c["content"],
                "source_id": c.get("source_id"),
                "document_id": c.get("document_id"),
                "chunk_id": c["chunk_id"],
                "version": c.get("version", "1.0"),
                "section": c.get("section", "N/A"),
                "score": c.get("similarity_score", 0.95),
            }
            for c in citations
        ]

    # If no search query provided, return available knowledge chunks
    stmt = (
        select(KnowledgeChunk)
        .options(selectinload(KnowledgeChunk.document).selectinload(KnowledgeDocument.source))
        .limit(limit)
    )
    res = await session.execute(stmt)
    chunks = list(res.scalars().all())

    if chunks:
        return [
            {
                "id": str(c.id),
                "title": c.document.title if c.document else "Regulatory Guideline",
                "framework": c.document.source.name if c.document and c.document.source else "NIST / SOC",
                "category": c.document.section if c.document else "SOP",
                "content": c.content,
                "source_id": str(c.document.source_id) if c.document else None,
                "document_id": str(c.document_id),
                "chunk_id": str(c.id),
                "version": c.document.source.version if c.document and c.document.source else "1.0",
                "section": c.document.section if c.document else "Section 3",
                "score": 1.0,
            }
            for c in chunks
        ]

    repo = KnowledgeRepository(session)
    return await repo.list_sources()
