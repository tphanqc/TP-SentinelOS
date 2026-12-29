"""Hybrid Vector + Keyword/IOC Reciprocal Rank Fusion (RRF) retriever for governed RAG.

Implements Spec 05 §2.1:
    RRF(d) = w_vec / (k + rank_vec(d)) + w_kw / (k + rank_kw(d))
    Default: w_vec = 0.55, w_kw = 0.45, k = 60

Combines semantic cosine similarity with BM25-style lexical TF-IDF + exact security
indicator matching (IPs, CVEs, SHA-256 hashes) so both conceptual queries and exact
IOC lookups return citation-anchored chunks under strict tenant/classification filters.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from core.schemas.evidence import DataClassification
from intelligence.memory.episodic import cosine_similarity
from intelligence.memory.long_term import SourceTrustTier
from intelligence.rag.embeddings import (
    DeterministicHashEmbeddingProvider,
    EmbeddingProvider,
)
from intelligence.rag.store import (
    CitationAnchor,
    RAGChunk,
    RAGVectorStore,
    chunk_document,
    make_chunk_id,
)

_LEXICAL_TOKEN_RE = re.compile(r"[a-z0-9_.:/-]{2,}")
_EXACT_IOC_RE = re.compile(
    r"(?i)(?:\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|\bcve-\d{4}-\d{4,7}\b"
    r"|\bsha256:[0-9a-f]{64}\b"
    r"|\b[0-9a-f]{32,64}\b)"
)


class HybridSearchWeights(BaseModel):
    """Tunable Reciprocal Rank Fusion weights (Spec 05 §2.1 defaults: 0.55 / 0.45 / k=60)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vector_weight: float = Field(default=0.55, ge=0.0, le=1.0)
    keyword_weight: float = Field(default=0.45, ge=0.0, le=1.0)
    rrf_k: int = Field(default=60, ge=1, le=1000)

    @model_validator(mode="after")
    def _non_zero_weights(self) -> HybridSearchWeights:
        if self.vector_weight + self.keyword_weight <= 0.0:
            msg = "vector_weight + keyword_weight must be strictly positive"
            raise ValueError(msg)
        return self


class RetrievalScope(BaseModel):
    """Access-control and metadata pre-filter applied before vector/keyword ranking."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(default="default", min_length=1, max_length=64)
    max_classification: DataClassification = "internal"
    allowed_trust_tiers: tuple[SourceTrustTier, ...] | None = None
    required_tags: tuple[str, ...] = ()
    doc_ids: tuple[str, ...] | None = None
    include_quarantined: bool = False


class RetrievedChunk(BaseModel):
    """Hybrid search result pairing a chunk with its SHA-256 citation and fusion diagnostics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk: RAGChunk
    citation: CitationAnchor
    rrf_score: float = Field(ge=0.0)
    vector_score: float
    keyword_score: float = Field(ge=0.0)
    vector_rank: int | None = None
    keyword_rank: int | None = None
    matched_iocs: tuple[str, ...] = ()


def extract_ioc_tokens(text: str) -> set[str]:
    """Extract normalized exact security indicators (IPs, CVEs, hashes) from text."""
    return {match.group(0).lower() for match in _EXACT_IOC_RE.finditer(text)}


def _tokenize_lexical(text: str) -> list[str]:
    return _LEXICAL_TOKEN_RE.findall(text.lower())


def _compute_keyword_scores(
    query: str,
    chunks: list[RAGChunk],
) -> tuple[dict[str, float], dict[str, tuple[str, ...]]]:
    """Compute BM25-inspired lexical TF-IDF + exact IOC boost over candidate chunks."""
    query_tokens = _tokenize_lexical(query)
    query_iocs = extract_ioc_tokens(query)
    if not chunks or (not query_tokens and not query_iocs):
        return {c.chunk_id: 0.0 for c in chunks}, {c.chunk_id: () for c in chunks}

    doc_tokens_map: dict[str, list[str]] = {}
    doc_freq: Counter[str] = Counter()
    total_len = 0

    for chunk in chunks:
        full_text = f"{chunk.section} {' '.join(chunk.tags)} {chunk.content}"
        toks = _tokenize_lexical(full_text)
        doc_tokens_map[chunk.chunk_id] = toks
        total_len += len(toks)
        for unique_tok in set(toks):
            doc_freq[unique_tok] += 1

    n_docs = len(chunks)
    avg_len = max(1.0, total_len / n_docs)
    k1 = 1.5
    b = 0.75

    scores: dict[str, float] = {}
    matched_iocs_map: dict[str, tuple[str, ...]] = {}

    for chunk in chunks:
        toks = doc_tokens_map[chunk.chunk_id]
        tf_counts = Counter(toks)
        dl = len(toks)

        bm25 = 0.0
        for q_tok in set(query_tokens):
            tf = tf_counts.get(q_tok, 0)
            if tf == 0:
                continue
            df = doc_freq.get(q_tok, 0)
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            denom = tf + k1 * (1.0 - b + b * (dl / avg_len))
            bm25 += idf * ((tf * (k1 + 1.0)) / denom)

        chunk_iocs = extract_ioc_tokens(chunk.content)
        ioc_overlap = tuple(sorted(query_iocs & chunk_iocs))
        ioc_boost = 5.0 * len(ioc_overlap)

        scores[chunk.chunk_id] = round(bm25 + ioc_boost, 6)
        matched_iocs_map[chunk.chunk_id] = ioc_overlap

    return scores, matched_iocs_map


class HybridRetriever:
    """Combines vector similarity and keyword/IOC matching via Reciprocal Rank Fusion."""

    def __init__(
        self,
        *,
        store: RAGVectorStore | None = None,
        embedder: EmbeddingProvider | None = None,
        weights: HybridSearchWeights | None = None,
    ) -> None:
        self._store = store or RAGVectorStore()
        self._embedder: EmbeddingProvider = embedder or DeterministicHashEmbeddingProvider()
        self._weights = weights or HybridSearchWeights()

    @property
    def store(self) -> RAGVectorStore:
        return self._store

    @property
    def embedder(self) -> EmbeddingProvider:
        return self._embedder

    @property
    def weights(self) -> HybridSearchWeights:
        return self._weights

    async def index_document(
        self,
        *,
        doc_id: str,
        text: str,
        tenant_id: str = "default",
        classification: DataClassification = "internal",
        source_trust_tier: SourceTrustTier = "internal_runbook",
        tags: Iterable[str] = (),
        metadata: dict[str, Any] | None = None,
        max_chunk_chars: int = 800,
        overlap_chars: int = 100,
        quarantined: bool = False,
        ingested_at: datetime | None = None,
    ) -> list[RAGChunk]:
        """Chunk, embed, attach SHA-256 citation anchors, and persist a document."""
        sections = chunk_document(
            doc_id,
            text,
            max_chunk_chars=max_chunk_chars,
            overlap_chars=overlap_chars,
        )
        if not sections:
            return []

        embed_inputs = [f"{s.section}\n{s.content}" for s in sections]
        vectors = await self._embedder.embed_batch(embed_inputs)
        norm_tags = tuple(sorted({t.strip().lower() for t in tags if t.strip()}))
        ts = ingested_at or datetime.now(UTC)

        chunks: list[RAGChunk] = []
        for sec, vec in zip(sections, vectors, strict=True):
            chunks.append(
                RAGChunk(
                    chunk_id=make_chunk_id(sec.doc_id, sec.chunk_index, sec.content_sha256),
                    doc_id=sec.doc_id,
                    section=sec.section,
                    chunk_index=sec.chunk_index,
                    content=sec.content,
                    content_sha256=sec.content_sha256,
                    embedding=vec,
                    embedding_model=self._embedder.model_id,
                    tenant_id=tenant_id,
                    classification=classification,
                    source_trust_tier=source_trust_tier,
                    tags=norm_tags,
                    quarantined=quarantined,
                    metadata=dict(metadata or {}),
                    ingested_at=ts,
                )
            )

        await self._store.upsert_chunks(chunks)
        return chunks

    async def retrieve(
        self,
        query: str,
        *,
        scope: RetrievalScope | None = None,
        top_k: int = 5,
        weights: HybridSearchWeights | None = None,
    ) -> list[RetrievedChunk]:
        """Run pre-filtered hybrid vector + keyword/IOC search fused with RRF."""
        if top_k <= 0 or not query.strip():
            return []

        active_scope = scope or RetrievalScope()
        active_weights = weights or self._weights

        candidates = await self._store.query_candidates(
            tenant_id=active_scope.tenant_id,
            max_classification=active_scope.max_classification,
            trust_tiers=active_scope.allowed_trust_tiers,
            required_tags=active_scope.required_tags,
            doc_ids=active_scope.doc_ids,
            include_quarantined=active_scope.include_quarantined,
        )
        if not candidates:
            return []

        query_vec = await self._embedder.embed(query)
        vec_scores: dict[str, float] = {
            c.chunk_id: round(max(0.0, cosine_similarity(query_vec, c.embedding)), 6)
            for c in candidates
        }
        kw_scores, matched_iocs_map = _compute_keyword_scores(query, candidates)

        # Rank vector path (1-indexed)
        vec_ordered = sorted(
            candidates,
            key=lambda c: (vec_scores[c.chunk_id], c.chunk_id),
            reverse=True,
        )
        vec_ranks: dict[str, int] = {
            c.chunk_id: rank
            for rank, c in enumerate(vec_ordered, start=1)
            if vec_scores[c.chunk_id] > 0.0
        }

        # Rank keyword/IOC path (1-indexed)
        kw_ordered = sorted(
            candidates,
            key=lambda c: (kw_scores[c.chunk_id], c.chunk_id),
            reverse=True,
        )
        kw_ranks: dict[str, int] = {
            c.chunk_id: rank
            for rank, c in enumerate(kw_ordered, start=1)
            if kw_scores[c.chunk_id] > 0.0
        }

        k = active_weights.rrf_k
        results: list[RetrievedChunk] = []
        for chunk in candidates:
            v_rank = vec_ranks.get(chunk.chunk_id)
            k_rank = kw_ranks.get(chunk.chunk_id)
            if v_rank is None and k_rank is None:
                continue

            rrf = 0.0
            if v_rank is not None:
                rrf += active_weights.vector_weight / (k + v_rank)
            if k_rank is not None:
                rrf += active_weights.keyword_weight / (k + k_rank)

            # Small deterministic bonus when exact IOC tokens matched so exact SOC lookups win ties
            matched_iocs = matched_iocs_map[chunk.chunk_id]
            if matched_iocs:
                rrf += 0.01 * len(matched_iocs)

            results.append(
                RetrievedChunk(
                    chunk=chunk,
                    citation=chunk.citation,
                    rrf_score=round(rrf, 8),
                    vector_score=vec_scores[chunk.chunk_id],
                    keyword_score=kw_scores[chunk.chunk_id],
                    vector_rank=v_rank,
                    keyword_rank=k_rank,
                    matched_iocs=matched_iocs,
                )
            )

        results.sort(
            key=lambda r: (r.rrf_score, r.keyword_score, r.vector_score, r.chunk.chunk_id),
            reverse=True,
        )
        return results[:top_k]
