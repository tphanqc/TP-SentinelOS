"""Model-agnostic provider adapter contracts, structured tool calls, and health models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.schemas.evidence import DataClassification, ensure_utc_datetime

ProviderLocality = Literal["external_cloud", "local"]
ProviderKind = Literal["openai", "anthropic", "google", "local", "mock"]
ChatRole = Literal["system", "user", "assistant", "tool"]
ReasoningTier = Literal["fast", "balanced", "strong"]
FinishReason = Literal["stop", "tool_calls", "length", "filtered", "error"]


class ModelProviderError(RuntimeError):
    """Base error raised when an underlying LLM provider fails."""


class ModelRateLimitError(ModelProviderError):
    """Raised when a model provider returns HTTP 429 or quota exhaustion."""


class ModelSchemaValidationError(ModelProviderError):
    """Raised when a model response violates the requested structured JSON schema."""


class ChatMessage(BaseModel):
    """Single message turn in a provider-neutral model conversation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: ChatRole
    content: str
    tool_call_id: str | None = None
    name: str | None = Field(default=None, max_length=128)


class ToolDefinition(BaseModel):
    """JSON-Schema tool specification exposed to a model for tool-call proposals."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=128)
    description: str = Field(min_length=1, max_length=1024)
    input_schema: dict[str, Any] = Field(default_factory=dict)


class ToolCallProposal(BaseModel):
    """Unprivileged tool invocation proposed by a model (must pass AgentTrust)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    call_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)


class TokenUsage(BaseModel):
    """Normalized prompt and completion token counters."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class ModelPricing(BaseModel):
    """Per-million-token inference pricing used for cost routing and metering."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    input_cost_per_1m_usd: float = Field(default=0.0, ge=0.0)
    output_cost_per_1m_usd: float = Field(default=0.0, ge=0.0)

    def calculate_cost_usd(self, usage: TokenUsage) -> float:
        """Compute exact USD cost for `usage` rounded to 8 decimal places."""
        raw = (
            (usage.prompt_tokens / 1_000_000.0) * self.input_cost_per_1m_usd
            + (usage.completion_tokens / 1_000_000.0) * self.output_cost_per_1m_usd
        )
        return round(raw, 8)


class ModelCapabilities(BaseModel):
    """Static capability and locality metadata advertised by a provider adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider_kind: ProviderKind
    model_id: str = Field(min_length=1, max_length=128)
    locality: ProviderLocality
    max_context_tokens: int = Field(ge=1024)
    reasoning_tier: ReasoningTier = "balanced"
    supports_tool_calling: bool = True
    supports_structured_output: bool = True
    pricing: ModelPricing = Field(default_factory=ModelPricing)


class ModelRequest(BaseModel):
    """Provider-neutral model completion request with sensitivity metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID | None = None
    agent_id: str = Field(min_length=1, max_length=128)
    messages: tuple[ChatMessage, ...] = Field(min_length=1)
    tools: tuple[ToolDefinition, ...] = ()
    response_json_schema: dict[str, Any] | None = None
    data_sensitivity: DataClassification = "internal"
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_output_tokens: int = Field(default=2048, ge=1, le=32768)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=120.0)


class ModelResponse(BaseModel):
    """Normalized model completion response with usage, latency, and cost metrics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: UUID
    provider_kind: ProviderKind
    model_id: str = Field(min_length=1, max_length=128)
    locality: ProviderLocality
    content: str = ""
    parsed_output: dict[str, Any] | None = None
    tool_calls: tuple[ToolCallProposal, ...] = ()
    usage: TokenUsage = Field(default_factory=TokenUsage)
    latency_ms: float = Field(default=0.0, ge=0.0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    finish_reason: FinishReason = "stop"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class ProviderHealth(BaseModel):
    """Health check snapshot for a registered model provider adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider_kind: ProviderKind
    model_id: str = Field(min_length=1, max_length=128)
    healthy: bool
    latency_ms: float | None = Field(default=None, ge=0.0)
    error: str | None = None
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("checked_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class ModelProviderAdapter(Protocol):
    """Unified async interface implemented by every cloud and local LLM adapter."""

    @property
    def capabilities(self) -> ModelCapabilities:
        """Static capabilities, locality, and pricing advertised by this adapter."""
        ...

    async def complete(self, request: ModelRequest) -> ModelResponse:
        """Execute a completion request and return a normalized `ModelResponse`."""
        ...

    async def health_check(self) -> ProviderHealth:
        """Probe provider availability and latency."""
        ...
