"""Async HTTP adapter for Anthropic Messages API."""

from __future__ import annotations

from typing import Any

import httpx
from pydantic import SecretStr

from core.models.base import (
    FinishReason,
    ModelCapabilities,
    ModelPricing,
    ModelRequest,
    ModelResponse,
    ModelSchemaValidationError,
    ProviderHealth,
    ReasoningTier,
    TokenUsage,
    ToolCallProposal,
)
from core.models.providers._http_base import (
    BaseHttpModelAdapter,
    parse_and_validate_structured_output,
)

_ANTHROPIC_STOP_MAP: dict[str, FinishReason] = {
    "end_turn": "stop",
    "stop_sequence": "stop",
    "tool_use": "tool_calls",
    "max_tokens": "length",
}


class AnthropicAdapter(BaseHttpModelAdapter):
    """Production async HTTP adapter for Anthropic Claude Messages API."""

    def __init__(
        self,
        *,
        api_key: SecretStr,
        model_id: str = "claude-sonnet-4-20250514",
        base_url: str = "https://api.anthropic.com/v1",
        anthropic_version: str = "2023-06-01",
        reasoning_tier: ReasoningTier = "strong",
        max_context_tokens: int = 200_000,
        pricing: ModelPricing | None = None,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.05,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._anthropic_version = anthropic_version
        caps = ModelCapabilities(
            provider_kind="anthropic",
            model_id=model_id,
            locality="external_cloud",
            max_context_tokens=max_context_tokens,
            reasoning_tier=reasoning_tier,
            supports_tool_calling=True,
            supports_structured_output=True,
            pricing=pricing
            or ModelPricing(input_cost_per_1m_usd=3.0, output_cost_per_1m_usd=15.0),
        )
        super().__init__(
            capabilities=caps,
            base_url=base_url,
            max_retries=max_retries,
            base_backoff_seconds=base_backoff_seconds,
            transport=transport,
        )

    def _headers(self) -> dict[str, str]:
        return {
            "x-api-key": self._api_key.get_secret_value(),
            "anthropic-version": self._anthropic_version,
            "Content-Type": "application/json",
        }

    def _build_payload(self, request: ModelRequest) -> dict[str, Any]:
        system_parts: list[str] = []
        messages: list[dict[str, Any]] = []
        for msg in request.messages:
            if msg.role == "system":
                system_parts.append(msg.content)
            elif msg.role == "tool":
                messages.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": msg.tool_call_id or "tool_call",
                                "content": msg.content,
                            }
                        ],
                    }
                )
            else:
                messages.append({"role": msg.role, "content": msg.content})

        payload: dict[str, Any] = {
            "model": self.capabilities.model_id,
            "max_tokens": request.max_output_tokens,
            "temperature": request.temperature,
            "messages": messages,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if request.tools:
            payload["tools"] = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.input_schema,
                }
                for tool in request.tools
            ]
        return payload

    async def complete(self, request: ModelRequest) -> ModelResponse:
        payload = self._build_payload(request)
        data, latency_ms = await self.post_json_with_retry(
            url=f"{self._base_url}/messages",
            headers=self._headers(),
            payload=payload,
            timeout_seconds=request.timeout_seconds,
        )

        blocks = data.get("content")
        if not isinstance(blocks, list):
            msg = "Anthropic response missing list 'content'"
            raise ModelSchemaValidationError(msg)

        text_parts: list[str] = []
        tool_calls: list[ToolCallProposal] = []
        for block in blocks:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text":
                text_parts.append(str(block.get("text", "")))
            elif btype == "tool_use":
                raw_input = block.get("input")
                if not isinstance(raw_input, dict):
                    msg = "Anthropic tool_use block input must be a JSON object"
                    raise ModelSchemaValidationError(msg)
                tool_calls.append(
                    ToolCallProposal(
                        call_id=str(block.get("id") or f"toolu_{len(tool_calls) + 1}"),
                        tool_name=str(block.get("name", "")),
                        arguments=raw_input,
                    )
                )

        content = "".join(text_parts)
        parsed_output = (
            parse_and_validate_structured_output(content, request.response_json_schema)
            if request.response_json_schema is not None and not tool_calls
            else None
        )

        raw_usage = data.get("usage") or {}
        usage = TokenUsage(
            prompt_tokens=int(raw_usage.get("input_tokens", 0)),
            completion_tokens=int(raw_usage.get("output_tokens", 0)),
        )
        raw_stop = str(data.get("stop_reason") or ("tool_use" if tool_calls else "end_turn"))
        finish_reason: FinishReason = _ANTHROPIC_STOP_MAP.get(raw_stop, "stop")

        return ModelResponse(
            request_id=request.request_id,
            provider_kind="anthropic",
            model_id=self.capabilities.model_id,
            locality="external_cloud",
            content=content,
            parsed_output=parsed_output,
            tool_calls=tuple(tool_calls),
            usage=usage,
            latency_ms=latency_ms,
            cost_usd=self.capabilities.pricing.calculate_cost_usd(usage),
            finish_reason=finish_reason,
        )

    async def health_check(self) -> ProviderHealth:
        return await self.probe_health_endpoint(
            url=f"{self._base_url}/models",
            headers=self._headers(),
        )
