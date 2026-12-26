from __future__ import annotations

import hashlib
import json
import logging
import math
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.knowledge import KnowledgeChunk, KnowledgeDocument

logger = logging.getLogger(__name__)

EMBEDDING_DIMENSION = 384
EMBEDDING_MODEL_NAME = "offline-token-features-v1"


def get_embedding_vector(text: str) -> list[float]:
    """Generate deterministic offline features, independent of external model availability."""
    words = [w for w in text.lower().split() if len(w) > 2]
    vector = [0.0] * EMBEDDING_DIMENSION
    raw_hash = hashlib.sha256(text.encode("utf-8")).digest()
    for i in range(EMBEDDING_DIMENSION):
        vector[i] = 0.1 * math.sin((i + 1) * 0.17 + raw_hash[i % len(raw_hash)] * 0.05)
    for w in words:
        w_hash = hashlib.sha256(w.encode("utf-8")).digest()
        for i in range(EMBEDDING_DIMENSION):
            vector[i] += math.sin((i + 1) * 0.31 + w_hash[i % len(w_hash)] * 0.07)

    norm = math.sqrt(sum(x * x for x in vector)) or 1.0
    return [round(x / norm, 6) for x in vector]


def cosine_similarity(v1: list[float], v2: list[float]) -> float:
    if len(v1) != len(v2) or not v1:
        return 0.0
    dot = sum(a * b for a, b in zip(v1, v2, strict=True))
    norm_a = math.sqrt(sum(a * a for a in v1))
    norm_b = math.sqrt(sum(b * b for b in v2))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class RAGService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def retrieve(
        self,
        query: str,
        limit: int = 5,
        framework: str | None = None,
        min_score: float = -1.0,
    ) -> list[dict[str, Any]]:
        query_vector = get_embedding_vector(query)

        stmt = (
            select(KnowledgeChunk)
            .options(
                selectinload(KnowledgeChunk.document).selectinload(KnowledgeDocument.source)
            )
        )
        res = await self.session.execute(stmt)
        chunks = list(res.scalars().all())

        scored_results: list[tuple[float, KnowledgeChunk]] = []
        for c in chunks:
            doc = c.document
            src = doc.source if doc else None

            if framework and src and framework.lower() not in src.name.lower():
                continue

            score = cosine_similarity(query_vector, c.embedding)
            if score >= min_score:
                scored_results.append((score, c))

        scored_results.sort(key=lambda x: x[0], reverse=True)
        top_k = scored_results[:limit]

        citations: list[dict[str, Any]] = []
        for score, c in top_k:
            doc = c.document
            src = doc.source if doc else None

            doc_meta = {}
            if doc and doc.document_metadata:
                try:
                    doc_meta = json.loads(doc.document_metadata)
                except Exception:
                    doc_meta = {}

            citations.append({
                "source_id": str(src.id) if src else None,
                "document_id": str(doc.id) if doc else None,
                "chunk_id": str(c.id),
                "title": doc.title if doc else "Unknown Guidance",
                "framework": src.name if src else "CYBER_INTEL",
                "version": src.version if src else "1.0",
                "section": doc.section if doc else "N/A",
                "similarity_score": round(score, 4),
                "content": c.content,
                "retrieval_metadata": {
                    "embedding_dimension": len(c.embedding),
                    "model": EMBEDDING_MODEL_NAME,
                    "chunk_index": c.chunk_index,
                    "document_metadata": doc_meta,
                },
            })

        return citations
