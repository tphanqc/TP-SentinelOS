"""Multi-criteria model router with circuit-breaker failover and egress governance (§6.2)."""

from __future__ import annotations

import time
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from core.models.accounting import ModelCostMeter
from core.models.base import (
    ModelProviderAdapter,
    ModelProviderError,
    ModelRequest,
    ModelResponse,
    ProviderKind,
    ProviderLocality,
    ReasoningTier,
)
from core.models.egress_guard import DataEgressBlockedError, DataEgressGuard
from core.models.profiles import RoutingProfile, get_default_profile

_REASONING_RANK: dict[ReasoningTier, int] = {
    "fast": 1,
    "balanced": 2,
    "strong": 3,
}


class NoEligibleModelError(ModelProviderError):
    """Raised when no registered healthy adapter satisfies hard routing constraints."""


class RoutingDecision(BaseModel):
    """Auditable routing metadata explaining why a model adapter was selected."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    selected_model_id: str
    provider_kind: ProviderKind
    locality: ProviderLocality
    score: float
    candidates_ranked: tuple[str, ...]
    fallback_used: bool = False
    redactions_applied: int = Field(default=0, ge=0)


class RoutedModelResult(BaseModel):
    """Combined provider response and auditable routing decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    response: ModelResponse
    decision: RoutingDecision


@dataclass
class _RegisteredModel:
    adapter: ModelProviderAdapter
    estimated_latency_ms: float
    avg_latency_ms: float
    success_count: int = 0
    failure_count: int = 0
    consecutive_failures: int = 0
    circuit_open_until: float = 0.0

    @property
    def reliability(self) -> float:
        total = self.success_count + self.failure_count
        if total == 0:
            return 1.0
        return self.success_count / total

    def is_circuit_open(self, now_mono: float) -> bool:
        return now_mono < self.circuit_open_until

    def record_success(self, latency_ms: float) -> None:
        self.success_count += 1
        self.consecutive_failures = 0
        self.circuit_open_until = 0.0
        if self.success_count == 1:
            self.avg_latency_ms = latency_ms
        else:
            self.avg_latency_ms = round((self.avg_latency_ms * 0.7) + (latency_ms * 0.3), 3)

    def record_failure(self, now_mono: float, *, threshold: int, cooldown_seconds: float) -> None:
        self.failure_count += 1
        self.consecutive_failures += 1
        if self.consecutive_failures >= threshold:
            self.circuit_open_until = now_mono + cooldown_seconds


def _estimate_prompt_tokens(request: ModelRequest) -> int:
    total_chars = sum(len(m.content) for m in request.messages)
    return max(1, total_chars // 4)


class ModelRouter:
    """Routes requests across cloud and local adapters using all 8 §6.2 criteria.

    Enforces:
    - Hard `restricted -> local` locality pinning (never leaks to external cloud).
    - Pre-transmission `DataEgressGuard` inspection on every outbound call.
    - Circuit-breaker reliability tracking and automatic failover across eligible models.
    - Per-investigation token/USD accounting via `ModelCostMeter`.
    """

    def __init__(
        self,
        *,
        egress_guard: DataEgressGuard | None = None,
        cost_meter: ModelCostMeter | None = None,
        circuit_failure_threshold: int = 2,
        circuit_cooldown_seconds: float = 30.0,
    ) -> None:
        if circuit_failure_threshold < 1:
            msg = "circuit_failure_threshold must be at least 1"
            raise ValueError(msg)
        if circuit_cooldown_seconds <= 0:
            msg = "circuit_cooldown_seconds must be positive"
            raise ValueError(msg)

        self._egress_guard = egress_guard or DataEgressGuard()
        self._cost_meter = cost_meter or ModelCostMeter()
        self._circuit_failure_threshold = circuit_failure_threshold
        self._circuit_cooldown_seconds = circuit_cooldown_seconds
        self._models: dict[str, _RegisteredModel] = {}

    @property
    def cost_meter(self) -> ModelCostMeter:
        return self._cost_meter

    @property
    def egress_guard(self) -> DataEgressGuard:
        return self._egress_guard

    def register_adapter(
        self,
        adapter: ModelProviderAdapter,
        *,
        estimated_latency_ms: float = 1_000.0,
    ) -> None:
        """Register a provider adapter keyed by `provider_kind:model_id`."""
        key = f"{adapter.capabilities.provider_kind}:{adapter.capabilities.model_id}"
        self._models[key] = _RegisteredModel(
            adapter=adapter,
            estimated_latency_ms=estimated_latency_ms,
            avg_latency_ms=estimated_latency_ms,
        )

    def registered_keys(self) -> list[str]:
        """Return sorted registered adapter keys."""
        return sorted(self._models.keys())

    def _score_candidate(
        self,
        entry: _RegisteredModel,
        request: ModelRequest,
        profile: RoutingProfile,
        required_context: int,
    ) -> float:
        caps = entry.adapter.capabilities
        model_rank = _REASONING_RANK[caps.reasoning_tier]
        min_rank = _REASONING_RANK[profile.min_reasoning_tier]

        # 1 & 2. Task complexity & reasoning tier alignment (0..30)
        if model_rank >= min_rank:
            # Avoid overpaying for strong models on low-complexity/low-cost tasks
            if profile.prefer_low_cost and model_rank > min_rank:
                reasoning_score = 22.0 - (model_rank - min_rank) * 4.0
            else:
                reasoning_score = 24.0 + (model_rank - min_rank) * 3.0
        else:
            reasoning_score = max(0.0, 12.0 - (min_rank - model_rank) * 6.0)

        # 3. Context length headroom (0..12)
        context_ratio = min(2.0, caps.max_context_tokens / max(1, required_context))
        context_score = 6.0 * context_ratio

        # 4. Data sensitivity locality preference (0..15)
        if request.data_sensitivity == "restricted":
            sensitivity_score = 15.0 if caps.locality == "local" else -1000.0
        elif request.data_sensitivity == "confidential":
            sensitivity_score = 12.0 if caps.locality == "local" else 6.0
        else:
            sensitivity_score = 8.0

        # 5. Latency SLA fit (0..15)
        if entry.avg_latency_ms <= profile.latency_sla_ms:
            latency_score = 15.0 * (1.0 - (entry.avg_latency_ms / (profile.latency_sla_ms * 2.0)))
        else:
            overshoot = entry.avg_latency_ms / profile.latency_sla_ms
            latency_score = max(0.0, 7.5 / overshoot)

        # 6. Inference cost efficiency (0..20 for low-cost roles, 0..10 otherwise)
        cost_weight = 20.0 if profile.prefer_low_cost or profile.task_complexity == "low" else 10.0
        in_cost = caps.pricing.input_cost_per_1m_usd
        if in_cost == 0.0:
            cost_score = cost_weight
        elif in_cost <= profile.max_input_cost_per_1m_usd:
            cost_score = cost_weight * (
                1.0 - (in_cost / max(0.01, profile.max_input_cost_per_1m_usd * 1.25))
            )
        else:
            cost_score = 0.0

        # 7. Provider reliability (0..15)
        reliability_score = 15.0 * entry.reliability

        # 8. Tool calling & structured output compatibility (0..8)
        compat_score = (4.0 if caps.supports_tool_calling else 0.0) + (
            4.0 if caps.supports_structured_output else 0.0
        )

        return round(
            reasoning_score
            + context_score
            + sensitivity_score
            + latency_score
            + cost_score
            + reliability_score
            + compat_score,
            4,
        )

    def rank_candidates(
        self,
        request: ModelRequest,
        *,
        profile: RoutingProfile,
        now_mono: float | None = None,
    ) -> list[tuple[str, _RegisteredModel, float]]:
        """Filter by hard constraints and return adapters sorted best-first."""
        now = time.monotonic() if now_mono is None else now_mono
        required_context = max(
            profile.min_context_tokens,
            _estimate_prompt_tokens(request) + request.max_output_tokens,
        )
        needs_tools = bool(request.tools) or profile.require_tool_calling
        needs_structured = request.response_json_schema is not None or (
            profile.require_structured_output
        )

        scored: list[tuple[str, _RegisteredModel, float]] = []
        for key, entry in self._models.items():
            caps = entry.adapter.capabilities

            # Hard constraint 1: restricted payloads NEVER leave local providers
            if request.data_sensitivity == "restricted" and caps.locality != "local":
                continue

            # Hard constraint 2: circuit breaker
            if entry.is_circuit_open(now):
                continue

            # Hard constraint 3: tool & structured output compatibility
            if needs_tools and not caps.supports_tool_calling:
                continue
            if needs_structured and not caps.supports_structured_output:
                continue

            # Hard constraint 4: context window fit
            if caps.max_context_tokens < required_context:
                continue

            score = self._score_candidate(entry, request, profile, required_context)
            scored.append((key, entry, score))

        scored.sort(key=lambda item: (-item[2], item[0]))
        return scored

    async def route_and_complete(
        self,
        request: ModelRequest,
        *,
        profile: RoutingProfile | None = None,
        role: str | None = None,
        investigation_budget_usd: float | None = None,
        now_mono: float | None = None,
    ) -> RoutedModelResult:
        """Select optimal eligible model, enforce DataEgressGuard, and failover on errors."""
        if request.investigation_id is not None and investigation_budget_usd is not None:
            self._cost_meter.check_budget(
                request.investigation_id,
                budget_usd=investigation_budget_usd,
            )

        effective_profile = profile or get_default_profile(role or "default")
        now = time.monotonic() if now_mono is None else now_mono
        ranked = self.rank_candidates(request, profile=effective_profile, now_mono=now)

        if not ranked:
            if request.data_sensitivity == "restricted":
                msg = (
                    "No healthy local model provider available for restricted payload; "
                    "cloud fallback is prohibited"
                )
                raise DataEgressBlockedError(msg)
            msg = (
                "No eligible healthy model provider found for profile "
                f"{effective_profile.profile_name!r}"
            )
            raise NoEligibleModelError(msg)

        ranked_keys = tuple(key for key, _entry, _score in ranked)
        last_error: Exception | None = None

        for idx, (_key, entry, score) in enumerate(ranked):
            caps = entry.adapter.capabilities
            inspection = self._egress_guard.inspect(request, target_locality=caps.locality)
            try:
                response = await entry.adapter.complete(inspection.sanitized_request)
            except ModelProviderError as exc:
                last_error = exc
                entry.record_failure(
                    time.monotonic() if now_mono is None else now_mono,
                    threshold=self._circuit_failure_threshold,
                    cooldown_seconds=self._circuit_cooldown_seconds,
                )
                continue

            entry.record_success(response.latency_ms)
            self._cost_meter.record(
                response,
                investigation_id=request.investigation_id,
                agent_id=request.agent_id,
            )
            decision = RoutingDecision(
                selected_model_id=caps.model_id,
                provider_kind=caps.provider_kind,
                locality=caps.locality,
                score=score,
                candidates_ranked=ranked_keys,
                fallback_used=idx > 0,
                redactions_applied=len(inspection.redactions),
            )
            return RoutedModelResult(response=response, decision=decision)

        if request.data_sensitivity == "restricted":
            msg = (
                "All eligible local providers failed for restricted payload; "
                "refusing fallback to external cloud providers"
            )
            raise DataEgressBlockedError(msg) from last_error

        raise last_error or NoEligibleModelError("All ranked model providers failed")
