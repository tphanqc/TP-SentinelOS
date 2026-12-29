"""Citation-anchored RAG chunking and dual PostgreSQL(pgvector)/SQLite/in-memory store."""

from __future__ import annotations

import hmac
import json
import re
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.evidence import (
    DataClassification,
    compute_sha256,
    ensure_utc_datetime,
    validate_sha256_digest,
)
from core.storage.db import DatabaseManager
from intelligence.memory.episodic import classification_permitted
from intelligence.memory.long_term import SourceTrustTier

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")


class CitationAnchor(BaseModel):
    """Immutable provenance citation linking every retrieved chunk to its exact SHA-256."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    doc_id: str = Field(min_length=1, max_length=256)
    section: str = Field(min_length=1, max_length=256)
    chunk_index: int = Field(ge=0)
    content_sha256: str
    source_trust_tier: SourceTrustTier

    @field_validator("content_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_digest(value)


class DocumentSectionChunk(BaseModel):
    """Unembedded chunk produced by section-aware document splitting."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    doc_id: str
    section: str
    chunk_index: int = Field(ge=0)
    content: str = Field(min_length=1)
    content_sha256: str


class RAGChunk(BaseModel):
    """Indexed, provenance-anchored chunk with embedding vector and access-control metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str = Field(min_length=1, max_length=256)
    doc_id: str = Field(min_length=1, max_length=256)
    section: str = Field(min_length=1, max_length=256)
    chunk_index: int = Field(ge=0)
    content: str = Field(min_length=1, max_length=32_768)
    content_sha256: str
    embedding: tuple[float, ...] = Field(min_length=1)
    embedding_model: str = Field(default="sentinel-hash-embed-v1", max_length=128)
    tenant_id: str = Field(default="default", min_length=1, max_length=64)
    classification: DataClassification = "internal"
    source_trust_tier: SourceTrustTier = "internal_runbook"
    tags: tuple[str, ...] = ()
    quarantined: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("content_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @field_validator("ingested_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _verify_content_hash(self) -> RAGChunk:
        expected = compute_sha256(self.content.encode("utf-8"))
        if not hmac.compare_digest(self.content_sha256, expected):
            msg = f"RAGChunk '{self.chunk_id}' content_sha256 does not match content bytes"
            raise ValueError(msg)
        return self

    @property
    def citation(self) -> CitationAnchor:
        """Return verifiable citation anchor (`doc_id`, `section`, `chunk_index`, `sha256`)."""
        return CitationAnchor(
            doc_id=self.doc_id,
            section=self.section,
            chunk_index=self.chunk_index,
            content_sha256=self.content_sha256,
            source_trust_tier=self.source_trust_tier,
        )


def chunk_document(
    doc_id: str,
    text: str,
    *,
    default_section: str = "root",
    max_chunk_chars: int = 800,
    overlap_chars: int = 100,
) -> list[DocumentSectionChunk]:
    """Split Markdown or plain-text documents into section-anchored SHA-256 chunks."""
    if max_chunk_chars < 64:
        msg = "max_chunk_chars must be >= 64"
        raise ValueError(msg)
    if overlap_chars < 0 or overlap_chars >= max_chunk_chars:
        msg = "overlap_chars must be in [0, max_chunk_chars)"
        raise ValueError(msg)

    sections: list[tuple[str, list[str]]] = []
    current_section = default_section.strip() or "root"
    current_lines: list[str] = []

    for line in text.splitlines():
        heading_match = _HEADING_RE.match(line)
        if heading_match is not None:
            if current_lines and "\n".join(current_lines).strip():
                sections.append((current_section, current_lines))
            current_section = heading_match.group(2).strip()
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines and "\n".join(current_lines).strip():
        sections.append((current_section, current_lines))

    chunks: list[DocumentSectionChunk] = []
    chunk_idx = 0
    step = max(1, max_chunk_chars - overlap_chars)

    for section_name, lines in sections:
        body = "\n".join(lines).strip()
        if not body:
            continue
        if len(body) <= max_chunk_chars:
            chunks.append(
                DocumentSectionChunk(
                    doc_id=doc_id,
                    section=section_name,
                    chunk_index=chunk_idx,
                    content=body,
                    content_sha256=compute_sha256(body.encode("utf-8")),
                )
            )
            chunk_idx += 1
            continue

        offset = 0
        while offset < len(body):
            segment = body[offset : offset + max_chunk_chars].strip()
            if segment:
                chunks.append(
                    DocumentSectionChunk(
                        doc_id=doc_id,
                        section=section_name,
                        chunk_index=chunk_idx,
                        content=segment,
                        content_sha256=compute_sha256(segment.encode("utf-8")),
                    )
                )
                chunk_idx += 1
            if offset + max_chunk_chars >= len(body):
                break
            offset += step

    return chunks


def make_chunk_id(doc_id: str, chunk_index: int, content_sha256: str) -> str:
    """Build deterministic chunk ID combining doc, ordinal, and SHA-256 prefix."""
    short_hash = content_sha256.split(":", 1)[1][:12]
    return f"{doc_id}#{chunk_index}:{short_hash}"


def _format_pgvector(values: Sequence[float]) -> str:
    return "[" + ",".join(f"{v:.8f}" for v in values) + "]"


def _parse_embedding(raw: Any) -> tuple[float, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(float(v) for v in raw)
    if isinstance(raw, str):
        cleaned = raw.strip()
        if cleaned.startswith("["):
            parsed = json.loads(cleaned)
            return tuple(float(v) for v in parsed)
    msg = f"Unsupported serialized embedding payload: {type(raw).__name__}"
    raise ValueError(msg)


def _normalize_dt(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=UTC) if raw.tzinfo is None else raw.astimezone(UTC)
    if isinstance(raw, str):
        dt = datetime.fromisoformat(raw)
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return datetime.now(UTC)


class RAGVectorStore:
    """Hybrid-ready RAG chunk store supporting PostgreSQL (pgvector), SQLite, and in-memory."""

    def __init__(self, db: DatabaseManager | None = None) -> None:
        self._db = db
        self._memory: dict[str, RAGChunk] = {}

    async def upsert_chunks(self, chunks: Sequence[RAGChunk]) -> int:
        """Idempotently store or update chunks in memory or SQL (`rag_chunks`)."""
        if not chunks:
            return 0

        if self._db is None:
            for chunk in chunks:
                self._memory[chunk.chunk_id] = chunk
            return len(chunks)

        async with self._db.engine.begin() as conn:
            dialect = conn.dialect.name
            for chunk in chunks:
                tags_json = json.dumps(list(chunk.tags))
                meta_json = json.dumps(chunk.metadata, sort_keys=True, default=str)
                if dialect == "postgresql":
                    stmt = sa.text(
                        """
                        INSERT INTO rag_chunks (
                            chunk_id, doc_id, section, chunk_index, content, content_sha256,
                            embedding, embedding_model, tenant_id, classification,
                            source_trust_tier, tags_json, quarantined, metadata_json, ingested_at
                        ) VALUES (
                            :chunk_id, :doc_id, :section, :chunk_index, :content, :content_sha256,
                            CAST(:embedding AS vector), :embedding_model, :tenant_id,
                            :classification, :source_trust_tier, CAST(:tags_json AS jsonb),
                            :quarantined, CAST(:metadata_json AS jsonb), :ingested_at
                        )
                        ON CONFLICT (chunk_id) DO UPDATE SET
                            content = EXCLUDED.content,
                            content_sha256 = EXCLUDED.content_sha256,
                            embedding = EXCLUDED.embedding,
                            quarantined = EXCLUDED.quarantined,
                            tags_json = EXCLUDED.tags_json,
                            metadata_json = EXCLUDED.metadata_json,
                            ingested_at = EXCLUDED.ingested_at
                        """
                    )
                    emb_param: Any = _format_pgvector(chunk.embedding)
                else:
                    stmt = sa.text(
                        """
                        INSERT INTO rag_chunks (
                            chunk_id, doc_id, section, chunk_index, content, content_sha256,
                            embedding_json, embedding_model, tenant_id, classification,
                            source_trust_tier, tags_json, quarantined, metadata_json, ingested_at
                        ) VALUES (
                            :chunk_id, :doc_id, :section, :chunk_index, :content, :content_sha256,
                            :embedding, :embedding_model, :tenant_id, :classification,
                            :source_trust_tier, :tags_json, :quarantined, :metadata_json,
                            :ingested_at
                        )
                        ON CONFLICT (chunk_id) DO UPDATE SET
                            content = excluded.content,
                            content_sha256 = excluded.content_sha256,
                            embedding_json = excluded.embedding_json,
                            quarantined = excluded.quarantined,
                            tags_json = excluded.tags_json,
                            metadata_json = excluded.metadata_json,
                            ingested_at = excluded.ingested_at
                        """
                    )
                    emb_param = json.dumps(list(chunk.embedding))

                await conn.execute(
                    stmt,
                    {
                        "chunk_id": chunk.chunk_id,
                        "doc_id": chunk.doc_id,
                        "section": chunk.section,
                        "chunk_index": chunk.chunk_index,
                        "content": chunk.content,
                        "content_sha256": chunk.content_sha256,
                        "embedding": emb_param,
                        "embedding_model": chunk.embedding_model,
                        "tenant_id": chunk.tenant_id,
                        "classification": chunk.classification,
                        "source_trust_tier": chunk.source_trust_tier,
                        "tags_json": tags_json,
                        "quarantined": chunk.quarantined,
                        "metadata_json": meta_json,
                        "ingested_at": (
                            chunk.ingested_at
                            if dialect == "postgresql"
                            else chunk.ingested_at.isoformat()
                        ),
                    },
                )
        return len(chunks)

    async def delete_document(self, doc_id: str, *, tenant_id: str = "default") -> int:
        """Delete all chunks belonging to `(tenant_id, doc_id)`."""
        if self._db is None:
            keys = [
                cid
                for cid, chunk in self._memory.items()
                if chunk.doc_id == doc_id and chunk.tenant_id == tenant_id
            ]
            for key in keys:
                self._memory.pop(key, None)
            return len(keys)

        async with self._db.engine.begin() as conn:
            res = await conn.execute(
                sa.text(
                    "DELETE FROM rag_chunks WHERE tenant_id = :tenant_id AND doc_id = :doc_id"
                ),
                {"tenant_id": tenant_id, "doc_id": doc_id},
            )
            return int(res.rowcount or 0)

    async def query_candidates(
        self,
        *,
        tenant_id: str = "default",
        max_classification: DataClassification = "internal",
        trust_tiers: Iterable[SourceTrustTier] | None = None,
        required_tags: Iterable[str] = (),
        doc_ids: Iterable[str] | None = None,
        include_quarantined: bool = False,
    ) -> list[RAGChunk]:
        """Load chunks pre-filtered by tenant, classification, quarantine, and metadata."""
        tier_set = set(trust_tiers) if trust_tiers is not None else None
        req_tags = {t.strip().lower() for t in required_tags if t.strip()}
        doc_set = set(doc_ids) if doc_ids is not None else None

        if self._db is None:
            source_chunks = list(self._memory.values())
        else:
            async with self._db.engine.connect() as conn:
                dialect = conn.dialect.name
                emb_col = "embedding::text AS embedding_raw" if dialect == "postgresql" else (
                    "embedding_json AS embedding_raw"
                )
                rows = (
                    await conn.execute(
                        sa.text(
                            f"""
                            SELECT chunk_id, doc_id, section, chunk_index, content,
                                   content_sha256, {emb_col}, embedding_model, tenant_id,
                                   classification, source_trust_tier, tags_json, quarantined,
                                   metadata_json, ingested_at
                            FROM rag_chunks
                            WHERE tenant_id = :tenant_id
                            """  # noqa: S608
                        ),
                        {"tenant_id": tenant_id},
                    )
                ).mappings()
                source_chunks = []
                for row in rows:
                    raw_tags = row["tags_json"]
                    parsed_tags = (
                        json.loads(raw_tags) if isinstance(raw_tags, str) else list(raw_tags or [])
                    )
                    raw_meta = row["metadata_json"]
                    parsed_meta = (
                        json.loads(raw_meta) if isinstance(raw_meta, str) else dict(raw_meta or {})
                    )
                    source_chunks.append(
                        RAGChunk(
                            chunk_id=str(row["chunk_id"]),
                            doc_id=str(row["doc_id"]),
                            section=str(row["section"]),
                            chunk_index=int(row["chunk_index"]),
                            content=str(row["content"]),
                            content_sha256=str(row["content_sha256"]),
                            embedding=_parse_embedding(row["embedding_raw"]),
                            embedding_model=str(row["embedding_model"]),
                            tenant_id=str(row["tenant_id"]),
                            classification=row["classification"],
                            source_trust_tier=row["source_trust_tier"],
                            tags=tuple(str(t) for t in parsed_tags),
                            quarantined=bool(row["quarantined"]),
                            metadata=parsed_meta,
                            ingested_at=_normalize_dt(row["ingested_at"]),
                        )
                    )

        filtered: list[RAGChunk] = []
        for chunk in source_chunks:
            if chunk.tenant_id != tenant_id:
                continue
            if not include_quarantined and chunk.quarantined:
                continue
            if not classification_permitted(chunk.classification, max_classification):
                continue
            if tier_set is not None and chunk.source_trust_tier not in tier_set:
                continue
            if doc_set is not None and chunk.doc_id not in doc_set:
                continue
            if req_tags and not req_tags.issubset({t.lower() for t in chunk.tags}):
                continue
            filtered.append(chunk)
        return filtered

    async def count(self) -> int:
        """Return total chunks stored."""
        if self._db is None:
            return len(self._memory)
        async with self._db.engine.connect() as conn:
            res = await conn.execute(sa.text("SELECT COUNT(*) FROM rag_chunks"))
            return int(res.scalar_one())
