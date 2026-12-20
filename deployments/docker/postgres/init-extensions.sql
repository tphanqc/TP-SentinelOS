-- TP-SentinelOS PostgreSQL Extension Bootstrap
-- Enables Apache AGE (Security Knowledge Graph) and pgvector (RAG embeddings) when installed.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'age') THEN
        CREATE EXTENSION IF NOT EXISTS age;
        LOAD 'age';
        SET search_path = ag_catalog, "$user", public;
        IF NOT EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = 'sentinel_security_graph') THEN
            PERFORM create_graph('sentinel_security_graph');
        END IF;
    END IF;
END
$$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector') THEN
        CREATE EXTENSION IF NOT EXISTS vector;
    END IF;
END
$$;
