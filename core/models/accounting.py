"""Per-investigation token usage and USD inference cost metering."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.models.base import ModelResponse, ProviderKind
from core.schemas.evidence import ensure_utc_datetime


class CostBudgetExceededError(RuntimeError):
    """Raised when an investigation exceeds its allocated USD inference budget."""


class UsageLedgerEntry(BaseModel):
    """Immutable accounting record for a single model completion call."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID | None = None
    agent_id: str = Field(min_length=1, max_length=128)
    provider_kind: ProviderKind
    model_id: str = Field(min_length=1, max_length=128)
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    cost_usd: float = Field(ge=0.0)
    latency_ms: float = Field(ge=0.0)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("recorded_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class InvestigationCostSummary(BaseModel):
    """Aggregated token, latency, and USD cost metrics for an investigation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    total_requests: int = Field(ge=0)
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    total_cost_usd: float = Field(ge=0.0)
    average_latency_ms: float = Field(ge=0.0)
    cost_by_agent: dict[str, float] = Field(default_factory=dict)
    cost_by_model: dict[str, float] = Field(default_factory=dict)


class ModelCostMeter:
    """Tracks per-investigation and global LLM token usage and USD spend."""

    def __init__(self) -> None:
        self._entries: list[UsageLedgerEntry] = []

    def record(
        self,
        response: ModelResponse,
        *,
        investigation_id: UUID | None,
        agent_id: str,
    ) -> UsageLedgerEntry:
        """Record usage and USD cost from a completed `ModelResponse`."""
        entry = UsageLedgerEntry(
            investigation_id=investigation_id,
            agent_id=agent_id,
            provider_kind=response.provider_kind,
            model_id=response.model_id,
            prompt_tokens=response.usage.prompt_tokens,
            completion_tokens=response.usage.completion_tokens,
            total_tokens=response.usage.total_tokens,
            cost_usd=response.cost_usd,
            latency_ms=response.latency_ms,
        )
        self._entries.append(entry)
        return entry

    def list_entries(self, investigation_id: UUID | None = None) -> list[UsageLedgerEntry]:
        """List all recorded entries, optionally filtered to one `investigation_id`."""
        if investigation_id is None:
            return list(self._entries)
        return [e for e in self._entries if e.investigation_id == investigation_id]

    def summarize_investigation(self, investigation_id: UUID) -> InvestigationCostSummary:
        """Compute total tokens, USD spend, latency, and per-agent/model breakdown."""
        entries = self.list_entries(investigation_id)
        if not entries:
            return InvestigationCostSummary(
                investigation_id=investigation_id,
                total_requests=0,
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                total_cost_usd=0.0,
                average_latency_ms=0.0,
            )

        by_agent: dict[str, float] = {}
        by_model: dict[str, float] = {}
        prompt_sum = 0
        completion_sum = 0
        cost_sum = 0.0
        latency_sum = 0.0

        for entry in entries:
            prompt_sum += entry.prompt_tokens
            completion_sum += entry.completion_tokens
            cost_sum += entry.cost_usd
            latency_sum += entry.latency_ms
            by_agent[entry.agent_id] = round(by_agent.get(entry.agent_id, 0.0) + entry.cost_usd, 8)
            by_model[entry.model_id] = round(by_model.get(entry.model_id, 0.0) + entry.cost_usd, 8)

        return InvestigationCostSummary(
            investigation_id=investigation_id,
            total_requests=len(entries),
            prompt_tokens=prompt_sum,
            completion_tokens=completion_sum,
            total_tokens=prompt_sum + completion_sum,
            total_cost_usd=round(cost_sum, 8),
            average_latency_ms=round(latency_sum / len(entries), 3),
            cost_by_agent=by_agent,
            cost_by_model=by_model,
        )

    def check_budget(self, investigation_id: UUID, *, budget_usd: float) -> float:
        """Return remaining USD budget or raise `CostBudgetExceededError` if spent."""
        if budget_usd <= 0.0:
            msg = "budget_usd must be positive"
            raise ValueError(msg)
        spent = self.summarize_investigation(investigation_id).total_cost_usd
        remaining = round(budget_usd - spent, 8)
        if remaining < 0.0:
            msg = (
                f"Investigation {investigation_id} exceeded budget "
                f"(${spent:.6f} > ${budget_usd:.6f})"
            )
            raise CostBudgetExceededError(msg)
        return remaining

    def total_cost_usd(self) -> float:
        """Return total USD spend across all recorded completions."""
        return round(sum(e.cost_usd for e in self._entries), 8)
