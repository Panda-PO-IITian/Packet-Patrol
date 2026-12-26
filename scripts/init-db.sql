-- PacketPatrol PostgreSQL Initialization Script
-- Enables vector extension for semantic RAG embeddings

CREATE EXTENSION IF NOT EXISTS "vector";

-- Verification notice
DO $$
BEGIN
    RAISE NOTICE 'PacketPatrol database initialized successfully with pgvector support.';
END $$;
