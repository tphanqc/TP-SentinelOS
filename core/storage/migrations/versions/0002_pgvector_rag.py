"""Add pgvector RAG chunks table with HNSW vector and GIN full-text indexes.

Revision ID: 0002_pgvector_rag
Revises: 0001_initial_core
Create Date: 2026-12-29 08:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_pgvector_rag"
down_revision: str | Sequence[str] | None = "0001_initial_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    dialect = op.get_bind().dialect.name

    if dialect == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS vector;")
        op.execute(
            """
            CREATE TABLE rag_chunks (
                chunk_id VARCHAR(256) PRIMARY KEY,
                doc_id VARCHAR(256) NOT NULL,
                section VARCHAR(256) NOT NULL,
                chunk_index INTEGER NOT NULL,
                content TEXT NOT NULL,
                content_sha256 VARCHAR(71) NOT NULL,
                embedding vector(384) NOT NULL,
                embedding_model VARCHAR(128) NOT NULL,
                tenant_id VARCHAR(64) NOT NULL DEFAULT 'default',
                classification VARCHAR(32) NOT NULL DEFAULT 'internal',
                source_trust_tier VARCHAR(32) NOT NULL DEFAULT 'internal_runbook',
                tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                quarantined BOOLEAN NOT NULL DEFAULT FALSE,
                metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                ingested_at TIMESTAMPTZ NOT NULL,
                tsv TSVECTOR GENERATED ALWAYS AS (
                    to_tsvector('english', coalesce(section, '') || ' ' || coalesce(content, ''))
                ) STORED
            );
            """
        )
        op.create_index(
            "ix_rag_chunks_scope",
            "rag_chunks",
            ["tenant_id", "classification", "source_trust_tier", "quarantined"],
        )
        op.create_index("ix_rag_chunks_doc_id", "rag_chunks", ["tenant_id", "doc_id"])
        op.execute(
            """
            CREATE INDEX ix_rag_chunks_embedding_hnsw
            ON rag_chunks
            USING hnsw (embedding vector_cosine_ops)
            WITH (m = 16, ef_construction = 64);
            """
        )
        op.execute(
            """
            CREATE INDEX ix_rag_chunks_tsv_gin
            ON rag_chunks
            USING gin (tsv);
            """
        )
    else:
        op.create_table(
            "rag_chunks",
            sa.Column("chunk_id", sa.String(length=256), primary_key=True),
            sa.Column("doc_id", sa.String(length=256), nullable=False),
            sa.Column("section", sa.String(length=256), nullable=False),
            sa.Column("chunk_index", sa.Integer(), nullable=False),
            sa.Column("content", sa.Text(), nullable=False),
            sa.Column("content_sha256", sa.String(length=71), nullable=False),
            sa.Column("embedding_json", sa.Text(), nullable=False),
            sa.Column("embedding_model", sa.String(length=128), nullable=False),
            sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="default"),
            sa.Column(
                "classification", sa.String(length=32), nullable=False, server_default="internal"
            ),
            sa.Column(
                "source_trust_tier",
                sa.String(length=32),
                nullable=False,
                server_default="internal_runbook",
            ),
            sa.Column("tags_json", sa.Text(), nullable=False, server_default="[]"),
            sa.Column("quarantined", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("metadata_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index(
            "ix_rag_chunks_scope",
            "rag_chunks",
            ["tenant_id", "classification", "source_trust_tier", "quarantined"],
        )
        op.create_index("ix_rag_chunks_doc_id", "rag_chunks", ["tenant_id", "doc_id"])


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute("DROP INDEX IF EXISTS ix_rag_chunks_tsv_gin;")
        op.execute("DROP INDEX IF EXISTS ix_rag_chunks_embedding_hnsw;")
    op.drop_index("ix_rag_chunks_doc_id", table_name="rag_chunks")
    op.drop_index("ix_rag_chunks_scope", table_name="rag_chunks")
    op.drop_table("rag_chunks")
