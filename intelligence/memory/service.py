"""Unified Three-Tier MemoryService enforcing investigation isolation and clearance."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.evidence import DataClassification
from intelligence.memory.episodic import EpisodicMemory, EpisodicSearchHit
from intelligence.memory.long_term import (
    KnowledgeCategory,
    KnowledgeSearchHit,
    LongTermKnowledge,
    SourceTrustTier,
)
from intelligence.memory.working import WorkingMemory


class MemoryAccessContext(BaseModel):
    """Caller identity, investigation boundary, and sensitivity clearance for memory reads."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    agent_id: str = Field(min_length=1, max_length=128)
    max_classification: DataClassification = "internal"


class AgentMemoryBundle(BaseModel):
    """Combined, clearance-filtered three-tier memory context returned to an agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    max_classification: DataClassification
    working_snapshot: dict[str, Any]
    episodic_hits: tuple[EpisodicSearchHit, ...] = ()
    knowledge_hits: tuple[KnowledgeSearchHit, ...] = ()


class MemoryService:
    """Facade uniting WorkingMemory, EpisodicMemory, and LongTermKnowledge with isolation."""

    def __init__(
        self,
        *,
        working: WorkingMemory | None = None,
        episodic: EpisodicMemory | None = None,
        long_term: LongTermKnowledge | None = None,
    ) -> None:
        self._working = working or WorkingMemory()
        self._episodic = episodic or EpisodicMemory()
        self._long_term = long_term or LongTermKnowledge()

    @property
    def working(self) -> WorkingMemory:
        return self._working

    @property
    def episodic(self) -> EpisodicMemory:
        return self._episodic

    @property
    def long_term(self) -> LongTermKnowledge:
        return self._long_term

    async def build_agent_context(
        self,
        access: MemoryAccessContext,
        *,
        query: str,
        iocs: Iterable[str] = (),
        knowledge_category: KnowledgeCategory | None = None,
        trust_tiers: Iterable[SourceTrustTier] | None = None,
        top_k_episodes: int = 3,
        top_k_knowledge: int = 3,
    ) -> AgentMemoryBundle:
        """Assemble isolated working state + clearance-filtered episodic & long-term knowledge."""
        working_snap = await self._working.snapshot(access.investigation_id)
        episodic_hits = await self._episodic.search(
            query,
            iocs=iocs,
            max_classification=access.max_classification,
            top_k=top_k_episodes,
        )
        knowledge_hits = self._long_term.search(
            query,
            category=knowledge_category,
            trust_tiers=trust_tiers,
            max_classification=access.max_classification,
            top_k=top_k_knowledge,
        )
        return AgentMemoryBundle(
            investigation_id=access.investigation_id,
            max_classification=access.max_classification,
            working_snapshot=working_snap,
            episodic_hits=tuple(episodic_hits),
            knowledge_hits=tuple(knowledge_hits),
        )
