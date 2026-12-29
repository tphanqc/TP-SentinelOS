"""Episodic Memory tier indexing completed investigations, root causes, and outcomes.

Supports deterministic offline vector similarity (384-dim hashed token/n-gram embeddings
with pluggable custom embedding functions), exact IOC overlap boosting, and strict
data-classification clearance filtering.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.schemas.evidence import DataClassification, ensure_utc_datetime

EpisodeOutcome = Literal[
    "true_positive",
    "false_positive",
    "benign_suspicious",
    "contained",
    "rolled_back",
]

DEFAULT_EMBEDDING_DIM = 384

CLASSIFICATION_RANK: dict[DataClassification, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}

EmbeddingFn = Callable[[str], tuple[float, ...]]

_TOKEN_RE = re.compile(r"[a-z0-9_.:/-]{2,}")


def classification_permitted(
    item_classification: DataClassification,
    max_classification: DataClassification,
) -> bool:
    """Return True iff `item_classification` is within caller's `max_classification` clearance."""
    return CLASSIFICATION_RANK[item_classification] <= CLASSIFICATION_RANK[max_classification]


def deterministic_embed_text(
    text: str,
    *,
    dimensions: int = DEFAULT_EMBEDDING_DIM,
) -> tuple[float, ...]:
    """Compute a deterministic L2-normalized hashed token + char-trigram vector for offline RAG."""
    vec = [0.0] * dimensions
    lowered = text.lower()
    tokens = _TOKEN_RE.findall(lowered)

    features: list[tuple[str, float]] = []
    for tok in tokens:
        features.append((f"tok:{tok}", 2.0))
        if len(tok) >= 4:
            for idx in range(len(tok) - 2):
                features.append((f"tri:{tok[idx:idx + 3]}", 0.5))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        raw_int = int.from_bytes(digest[:4], "big")
        bucket = raw_int % dimensions
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        return tuple(vec)
    return tuple(v / norm for v in vec)


def cosine_similarity(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    """Compute cosine similarity between two equal-length vectors in [-1.0, 1.0]."""
    if len(a) != len(b):
        msg = f"Vector dimension mismatch: {len(a)} vs {len(b)}"
        raise ValueError(msg)
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (norm_a * norm_b)))


class EpisodicRecord(BaseModel):
    """Completed investigation memory entry capturing root cause and verified outcomes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    episode_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    title: str = Field(min_length=1, max_length=256)
    summary: str = Field(min_length=1, max_length=4096)
    root_cause: str = Field(min_length=1, max_length=2048)
    outcome: EpisodeOutcome
    remediation_summary: str = Field(default="", max_length=2048)
    rollback_lesson: str = Field(default="", max_length=1024)
    iocs: tuple[str, ...] = ()
    mitre_techniques: tuple[str, ...] = ()
    affected_assets: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    classification: DataClassification = "internal"
    confidence: float = Field(ge=0.0, le=1.0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    def searchable_text(self) -> str:
        """Build canonical indexable text representation for semantic embedding."""
        parts = [
            self.title,
            self.summary,
            self.root_cause,
            self.outcome,
            self.remediation_summary,
            self.rollback_lesson,
            " ".join(self.iocs),
            " ".join(self.mitre_techniques),
            " ".join(self.affected_assets),
        ]
        return " ".join(p for p in parts if p)


class EpisodicSearchHit(BaseModel):
    """Ranked historical episode match with vector similarity and exact IOC overlap."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    record: EpisodicRecord
    similarity_score: float = Field(ge=0.0)
    matched_iocs: tuple[str, ...] = ()


class EpisodicMemory:
    """Indexes and retrieves historical security investigations via vector similarity + IOCs."""

    def __init__(self, *, embed_fn: EmbeddingFn | None = None) -> None:
        self._embed_fn: EmbeddingFn = embed_fn or deterministic_embed_text
        self._records: dict[UUID, EpisodicRecord] = {}
        self._embeddings: dict[UUID, tuple[float, ...]] = {}

    async def record_episode(self, episode: EpisodicRecord) -> EpisodicRecord:
        """Index a completed investigation episode with its semantic vector embedding."""
        vector = self._embed_fn(episode.searchable_text())
        self._records[episode.episode_id] = episode
        self._embeddings[episode.episode_id] = vector
        return episode

    async def get(
        self,
        episode_id: UUID,
        *,
        max_classification: DataClassification = "internal",
    ) -> EpisodicRecord | None:
        """Retrieve an episode by ID if permitted by `max_classification`."""
        record = self._records.get(episode_id)
        if record is None:
            return None
        if not classification_permitted(record.classification, max_classification):
            return None
        return record

    async def list_false_positives(
        self,
        *,
        max_classification: DataClassification = "internal",
    ) -> list[EpisodicRecord]:
        """Return all indexed false-positive patterns within caller clearance."""
        return [
            rec
            for rec in sorted(self._records.values(), key=lambda r: r.created_at, reverse=True)
            if rec.outcome == "false_positive"
            and classification_permitted(rec.classification, max_classification)
        ]

    async def search(
        self,
        query: str,
        *,
        iocs: Iterable[str] = (),
        outcomes: Iterable[EpisodeOutcome] | None = None,
        max_classification: DataClassification = "internal",
        top_k: int = 5,
        min_score: float = 0.0,
    ) -> list[EpisodicSearchHit]:
        """Retrieve top-k similar past investigations enforcing sensitivity clearance."""
        if top_k <= 0:
            return []

        query_vec = self._embed_fn(query)
        query_iocs = {ioc.strip().lower() for ioc in iocs if ioc.strip()}
        outcome_filter = set(outcomes) if outcomes is not None else None

        hits: list[EpisodicSearchHit] = []
        for eid, record in self._records.items():
            if not classification_permitted(record.classification, max_classification):
                continue
            if outcome_filter is not None and record.outcome not in outcome_filter:
                continue

            vec_sim = max(0.0, cosine_similarity(query_vec, self._embeddings[eid]))
            rec_iocs = {ioc.strip().lower() for ioc in record.iocs}
            overlap = tuple(sorted(query_iocs & rec_iocs))
            ioc_boost = min(0.50, 0.25 * len(overlap))
            combined = round(vec_sim + ioc_boost, 6)

            if combined >= min_score:
                hits.append(
                    EpisodicSearchHit(
                        record=record,
                        similarity_score=combined,
                        matched_iocs=overlap,
                    )
                )

        hits.sort(
            key=lambda h: (h.similarity_score, h.record.created_at),
            reverse=True,
        )
        return hits[:top_k]

    def count(self) -> int:
        """Return total indexed episodes."""
        return len(self._records)
