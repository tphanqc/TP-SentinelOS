"""Structured evidence-backed investigation findings contract (§3.2)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.actions import ProposedAction
from core.schemas.evidence import ensure_utc_datetime, validate_sha256_digest


class ObservedFact(BaseModel):
    """Telemetry-grounded factual observation citing one or more EvidenceStore digests."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    statement: str = Field(min_length=1, max_length=2048)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    source_tool: str = Field(min_length=1, max_length=128)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("statement")
    @classmethod
    def _non_blank_statement(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "ObservedFact statement cannot be blank"
            raise ValueError(msg)
        return stripped

    @field_validator("evidence_refs")
    @classmethod
    def _validate_refs(cls, refs: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_sha256_digest(ref) for ref in refs)

    @field_validator("observed_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class AgentFinding(BaseModel):
    """Canonical structured finding emitted by every specialist and investigator agent.

    Enforces all six mandatory §3.2 sections:
    - observed_facts
    - evidence_refs
    - inferred_conclusions
    - confidence (0.0 - 1.0)
    - unverified_hypotheses
    - recommended_actions (ProposedAction only)
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    agent_id: str = Field(min_length=1, max_length=128)
    agent_role: str = Field(min_length=1, max_length=128)
    summary: str = Field(min_length=1, max_length=2048)
    observed_facts: tuple[ObservedFact, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    inferred_conclusions: tuple[str, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    unverified_hypotheses: tuple[str, ...] = ()
    recommended_actions: tuple[ProposedAction, ...] = ()
    truncated: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("evidence_refs")
    @classmethod
    def _validate_evidence_refs(cls, refs: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_sha256_digest(ref) for ref in refs)

    @field_validator("created_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_evidence_lineage_and_confidence(self) -> AgentFinding:
        declared_refs = set(self.evidence_refs)
        for fact in self.observed_facts:
            missing = set(fact.evidence_refs) - declared_refs
            if missing:
                msg = f"ObservedFact cites evidence_refs not declared on finding: {sorted(missing)}"
                raise ValueError(msg)

        if not self.observed_facts and self.confidence > 0.5:
            msg = "Confidence cannot exceed 0.5 when no observed_facts are cited"
            raise ValueError(msg)

        for action in self.recommended_actions:
            if action.investigation_id != self.investigation_id:
                msg = "Recommended action investigation_id must match finding investigation_id"
                raise ValueError(msg)

        return self
