"""Deterministic offline mock provider adapter for unit, integration, and replay tests."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from typing import Any

from core.models.base import (
    FinishReason,
    ModelCapabilities,
    ModelPricing,
    ModelProviderError,
    ModelRequest,
    ModelResponse,
    ProviderHealth,
    ProviderKind,
    ProviderLocality,
    ReasoningTier,
    TokenUsage,
    ToolCallProposal,
)
from core.models.providers._http_base import parse_and_validate_structured_output


class DeterministicMockAdapter:
    """Scriptable offline `ModelProviderAdapter` with zero network dependencies."""

    def __init__(
        self,
        *,
        model_id: str = "mock-sentinel-v1",
        provider_kind: ProviderKind = "mock",
        locality: ProviderLocality = "local",
        reasoning_tier: ReasoningTier = "strong",
        max_context_tokens: int = 128_000,
        pricing: ModelPricing | None = None,
        supports_tool_calling: bool = True,
        default_content: str = '{"status": "ok"}',
        responder: Callable[[ModelRequest], ModelResponse] | None = None,
        healthy: bool = True,
    ) -> None:
        self._capabilities = ModelCapabilities(
            provider_kind=provider_kind,
            model_id=model_id,
            locality=locality,
            max_context_tokens=max_context_tokens,
            reasoning_tier=reasoning_tier,
            supports_tool_calling=supports_tool_calling,
            supports_structured_output=True,
            pricing=pricing or ModelPricing(input_cost_per_1m_usd=0.0, output_cost_per_1m_usd=0.0),
        )
        self._default_content = default_content
        self._responder = responder
        self._healthy = healthy
        self._scripted: deque[dict[str, Any] | Exception] = deque()
        self.recorded_requests: list[ModelRequest] = []

    @property
    def capabilities(self) -> ModelCapabilities:
        return self._capabilities

    def enqueue_response(
        self,
        *,
        content: str = "",
        tool_calls: tuple[ToolCallProposal, ...] = (),
        prompt_tokens: int = 100,
        completion_tokens: int = 50,
        latency_ms: float = 5.0,
        finish_reason: FinishReason = "stop",
    ) -> None:
        """Queue a deterministic scripted completion returned on the next `complete()` call."""
        self._scripted.append(
            {
                "content": content,
                "tool_calls": tool_calls,
                "usage": TokenUsage(
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                ),
                "latency_ms": latency_ms,
                "finish_reason": finish_reason,
            }
        )

    def enqueue_error(self, error: Exception) -> None:
        """Queue an exception to simulate transient outages or rate limits."""
        self._scripted.append(error)

    def set_healthy(self, healthy: bool) -> None:
        """Toggle health_check status for failover testing."""
        self._healthy = healthy

    async def complete(self, request: ModelRequest) -> ModelResponse:
        self.recorded_requests.append(request)

        if self._scripted:
            item = self._scripted.popleft()
            if isinstance(item, Exception):
                raise item
            content = str(item["content"])
            tool_calls: tuple[ToolCallProposal, ...] = item["tool_calls"]
            usage: TokenUsage = item["usage"]
            latency_ms = float(item["latency_ms"])
            finish_reason: FinishReason = item["finish_reason"]
        elif self._responder is not None:
            resp = self._responder(request)
            if request.response_json_schema is not None and not resp.tool_calls:
                parsed = parse_and_validate_structured_output(
                    resp.content, request.response_json_schema
                )
                return resp.model_copy(update={"parsed_output": parsed})
            return resp
        else:
            if not self._healthy:
                msg = f"Mock provider {self._capabilities.model_id} is unhealthy"
                raise ModelProviderError(msg)
            content = self._default_content
            tool_calls = ()
            usage = TokenUsage(prompt_tokens=64, completion_tokens=32)
            latency_ms = 2.0
            finish_reason = "stop"

        parsed_output = (
            parse_and_validate_structured_output(content, request.response_json_schema)
            if request.response_json_schema is not None and not tool_calls
            else None
        )
        return ModelResponse(
            request_id=request.request_id,
            provider_kind=self._capabilities.provider_kind,
            model_id=self._capabilities.model_id,
            locality=self._capabilities.locality,
            content=content,
            parsed_output=parsed_output,
            tool_calls=tool_calls,
            usage=usage,
            latency_ms=latency_ms,
            cost_usd=self._capabilities.pricing.calculate_cost_usd(usage),
            finish_reason=finish_reason,
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(
            provider_kind=self._capabilities.provider_kind,
            model_id=self._capabilities.model_id,
            healthy=self._healthy,
            latency_ms=1.0,
            error=None if self._healthy else "mock unhealthy",
        )
