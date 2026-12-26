"""RAG Knowledge base schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class KnowledgeDocumentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_id: uuid.UUID
    title: str
    section: str
    document_metadata: str
    created_at: datetime


class KnowledgeSourceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    version: str
    description: str
    source_url: str | None = None
    documents: list[KnowledgeDocumentResponse] = []
    created_at: datetime
