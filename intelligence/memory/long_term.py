"""Long-Term Knowledge tier for security policies, topologies, runbooks, and threat playbooks.

Every entry is versioned, content-addressed via SHA-256 provenance, tagged with a
`SourceTrustTier`, and strictly gated by data classification clearance.
"""

from __future__ import annotations

import hmac
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.evidence import (
    DataClassification,
    compute_sha256,
    ensure_utc_datetime,
    validate_sha256_digest,
)
from core.storage.asset_inventory import AssetInventory
from intelligence.memory.episodic import (
    EmbeddingFn,
    classification_permitted,
    cosine_similarity,
    deterministic_embed_text,
)

KnowledgeCategory = Literal[
    "security_policy",
    "asset_topology",
    "runbook",
    "threat_playbook",
    "mitre_mapping",
    "advisory",
]
SourceTrustTier = Literal["internal_policy", "internal_runbook", "external_ti"]


class MemoryAccessDeniedError(PermissionError):
    """Raised when a caller attempts to read memory above its data-classification clearance."""


class KnowledgeProvenance(BaseModel):
    """Immutable provenance metadata binding a knowledge entry to its source and SHA-256."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_name: str = Field(min_length=1, max_length=128)
    source_trust_tier: SourceTrustTier
    author: str = Field(min_length=1, max_length=128)
    content_sha256: str
    reference_uri: str = Field(default="", max_length=512)

    @field_validator("content_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_digest(value)


class KnowledgeEntry(BaseModel):
    """Versioned organizational security knowledge document with verified SHA-256 provenance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entry_id: str = Field(min_length=1, max_length=128)
    version: int = Field(ge=1)
    category: KnowledgeCategory
    title: str = Field(min_length=1, max_length=256)
    content: str = Field(min_length=1, max_length=65_536)
    tags: tuple[str, ...] = ()
    classification: DataClassification = "internal"
    provenance: KnowledgeProvenance
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("updated_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _verify_provenance_hash(self) -> KnowledgeEntry:
        expected = compute_sha256(self.content.encode("utf-8"))
        if not hmac.compare_digest(self.provenance.content_sha256, expected):
            msg = f"KnowledgeEntry '{self.entry_id}' provenance content_sha256 mismatch"
            raise ValueError(msg)
        return self

    def searchable_text(self) -> str:
        return f"{self.title} {self.category} {' '.join(self.tags)} {self.content}"


class KnowledgeSearchHit(BaseModel):
    """Ranked Long-Term Knowledge search hit with relevance score."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entry: KnowledgeEntry
    score: float = Field(ge=0.0)


class LongTermKnowledge:
    """Versioned, clearance-filtered repository of policies, topologies, runbooks, and playbooks."""

    def __init__(self, *, embed_fn: EmbeddingFn | None = None) -> None:
        self._embed_fn: EmbeddingFn = embed_fn or deterministic_embed_text
        self._history: dict[str, list[KnowledgeEntry]] = {}
        self._embeddings: dict[tuple[str, int], tuple[float, ...]] = {}

    def upsert(
        self,
        *,
        entry_id: str,
        category: KnowledgeCategory,
        title: str,
        content: str,
        source_name: str,
        source_trust_tier: SourceTrustTier,
        author: str,
        tags: Iterable[str] = (),
        classification: DataClassification = "internal",
        reference_uri: str = "",
        updated_at: datetime | None = None,
    ) -> KnowledgeEntry:
        """Create or publish a new immutable version of `entry_id` with SHA-256 provenance."""
        cleaned_id = entry_id.strip()
        if not cleaned_id:
            msg = "entry_id cannot be blank"
            raise ValueError(msg)

        versions = self._history.setdefault(cleaned_id, [])
        next_version = len(versions) + 1
        norm_tags = tuple(sorted({t.strip().lower() for t in tags if t.strip()}))
        content_hash = compute_sha256(content.encode("utf-8"))
        ts = ensure_utc_datetime(updated_at or datetime.now(UTC))

        entry = KnowledgeEntry(
            entry_id=cleaned_id,
            version=next_version,
            category=category,
            title=title.strip(),
            content=content,
            tags=norm_tags,
            classification=classification,
            provenance=KnowledgeProvenance(
                source_name=source_name.strip(),
                source_trust_tier=source_trust_tier,
                author=author.strip(),
                content_sha256=content_hash,
                reference_uri=reference_uri.strip(),
            ),
            updated_at=ts,
        )
        versions.append(entry)
        self._embeddings[(cleaned_id, next_version)] = self._embed_fn(entry.searchable_text())
        return entry

    def get(
        self,
        entry_id: str,
        *,
        version: int | None = None,
        max_classification: DataClassification = "internal",
    ) -> KnowledgeEntry | None:
        """Fetch latest (or specific) version of `entry_id`, enforcing sensitivity clearance."""
        versions = self._history.get(entry_id.strip())
        if not versions:
            return None
        if version is None:
            entry = versions[-1]
        else:
            if version < 1 or version > len(versions):
                return None
            entry = versions[version - 1]

        if not classification_permitted(entry.classification, max_classification):
            msg = (
                f"Access denied to knowledge entry '{entry.entry_id}' "
                f"(classification='{entry.classification}' > clearance='{max_classification}')"
            )
            raise MemoryAccessDeniedError(msg)
        return entry

    def get_history(
        self,
        entry_id: str,
        *,
        max_classification: DataClassification = "internal",
    ) -> list[KnowledgeEntry]:
        """Return all versions of `entry_id` permitted under `max_classification`."""
        versions = self._history.get(entry_id.strip(), [])
        return [
            e
            for e in versions
            if classification_permitted(e.classification, max_classification)
        ]

    def search(
        self,
        query: str,
        *,
        category: KnowledgeCategory | None = None,
        tags: Iterable[str] = (),
        trust_tiers: Iterable[SourceTrustTier] | None = None,
        max_classification: DataClassification = "internal",
        top_k: int = 5,
    ) -> list[KnowledgeSearchHit]:
        """Search latest versions using hybrid cosine similarity + tag overlap and clearance."""
        if top_k <= 0:
            return []

        query_vec = self._embed_fn(query)
        required_tags = {t.strip().lower() for t in tags if t.strip()}
        tier_filter = set(trust_tiers) if trust_tiers is not None else None

        hits: list[KnowledgeSearchHit] = []
        for entry_id, versions in self._history.items():
            latest = versions[-1]
            if not classification_permitted(latest.classification, max_classification):
                continue
            if category is not None and latest.category != category:
                continue
            if tier_filter is not None and latest.provenance.source_trust_tier not in tier_filter:
                continue
            if required_tags and not required_tags.issubset(set(latest.tags)):
                continue

            vec_sim = max(
                0.0,
                cosine_similarity(query_vec, self._embeddings[(entry_id, latest.version)]),
            )
            query_terms = {tok.strip().lower() for tok in query.split() if len(tok.strip()) >= 2}
            tag_overlap = len(query_terms & set(latest.tags))
            score = round(vec_sim + min(0.30, 0.15 * tag_overlap), 6)
            hits.append(KnowledgeSearchHit(entry=latest, score=score))

        hits.sort(key=lambda h: (h.score, h.entry.updated_at), reverse=True)
        return hits[:top_k]

    def sync_from_asset_inventory(
        self,
        inventory: AssetInventory,
        *,
        author: str = "system:asset_inventory",
    ) -> list[KnowledgeEntry]:
        """Generate or update versioned `asset_topology` summaries from `AssetInventory`."""
        synced: list[KnowledgeEntry] = []
        for asset in inventory.list_all():
            ips = ", ".join(asset.ip_addresses) if asset.ip_addresses else (asset.cidr or "none")
            content = (
                f"Asset {asset.name} ({asset.asset_id}) is a {asset.kind} in {asset.environment} "
                f"owned by {asset.owner} with criticality {asset.criticality_score}/100, "
                f"classification {asset.data_classification}, network addresses: {ips}."
            )
            entry = self.upsert(
                entry_id=f"topology:{asset.asset_id}",
                category="asset_topology",
                title=f"Asset Topology: {asset.name}",
                content=content,
                source_name="asset_inventory",
                source_trust_tier="internal_policy",
                author=author,
                tags=(asset.kind, asset.environment, asset.owner, *asset.tags),
                classification=asset.data_classification,
            )
            synced.append(entry)
        return synced

    def count(self) -> int:
        """Return number of distinct logical knowledge entries."""
        return len(self._history)
