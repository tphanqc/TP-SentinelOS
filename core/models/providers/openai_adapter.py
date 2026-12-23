"""Async HTTP adapter for OpenAI Chat Completions API."""

from __future__ import annotations

import json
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

_OPENAI_FINISH_MAP: dict[str, FinishReason] = {
    "stop": "stop",
    "tool_calls": "tool_calls",
    "length": "length",
    "content_filter": "filtered",
}


def build_openai_chat_payload(model_id: str, request: ModelRequest) -> dict[str, Any]:
    """Serialize a canonical `ModelRequest` to an OpenAI-compatible payload."""
    messages: list[dict[str, Any]] = []
    for msg in request.messages:
        entry: dict[str, Any] = {"role": msg.role, "content": msg.content}
        if msg.tool_call_id is not None:
            entry["tool_call_id"] = msg.tool_call_id
        if msg.name is not None:
            entry["name"] = msg.name
        messages.append(entry)

    payload: dict[str, Any] = {
        "model": model_id,
        "messages": messages,
        "temperature": request.temperature,
        "max_tokens": request.max_output_tokens,
    }
    if request.tools:
        payload["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.input_schema,
                },
            }
            for tool in request.tools
        ]
    if request.response_json_schema is not None:
        payload["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": "sentinel_structured_output",
                "strict": True,
                "schema": request.response_json_schema,
            },
        }
    return payload


def parse_openai_chat_response(
    *,
    data: dict[str, Any],
    request: ModelRequest,
    capabilities: ModelCapabilities,
    latency_ms: float,
) -> ModelResponse:
    """Normalize an OpenAI-compatible JSON body into a canonical `ModelResponse`."""
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        msg = "OpenAI-compatible response missing non-empty 'choices'"
        raise ModelSchemaValidationError(msg)

    choice = choices[0]
    message = choice.get("message")
    if not isinstance(message, dict):
        msg = "OpenAI-compatible response missing 'choices[0].message'"
        raise ModelSchemaValidationError(msg)

    content = message.get("content") or ""
    if not isinstance(content, str):
        msg = "OpenAI-compatible response message content must be a string"
        raise ModelSchemaValidationError(msg)

    tool_calls: list[ToolCallProposal] = []
    raw_tool_calls = message.get("tool_calls") or []
    if not isinstance(raw_tool_calls, list):
        msg = "OpenAI-compatible tool_calls must be a list"
        raise ModelSchemaValidationError(msg)

    for raw_tc in raw_tool_calls:
        fn = raw_tc.get("function", {}) if isinstance(raw_tc, dict) else {}
        raw_args = fn.get("arguments", "{}")
        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
        except json.JSONDecodeError as exc:
            msg = f"Malformed JSON in OpenAI tool_call arguments: {exc}"
            raise ModelSchemaValidationError(msg) from exc
        if not isinstance(args, dict):
            msg = "OpenAI tool_call arguments must decode to a JSON object"
            raise ModelSchemaValidationError(msg)
        tool_calls.append(
            ToolCallProposal(
                call_id=str(raw_tc.get("id") or f"call_{len(tool_calls) + 1}"),
                tool_name=str(fn.get("name", "")),
                arguments=args,
            )
        )

    parsed_output = (
        parse_and_validate_structured_output(content, request.response_json_schema)
        if request.response_json_schema is not None and not tool_calls
        else None
    )

    raw_usage = data.get("usage") or {}
    usage = TokenUsage(
        prompt_tokens=int(raw_usage.get("prompt_tokens", 0)),
        completion_tokens=int(raw_usage.get("completion_tokens", 0)),
    )
    raw_finish = str(choice.get("finish_reason") or ("tool_calls" if tool_calls else "stop"))
    finish_reason: FinishReason = _OPENAI_FINISH_MAP.get(raw_finish, "stop")

    return ModelResponse(
        request_id=request.request_id,
        provider_kind=capabilities.provider_kind,
        model_id=capabilities.model_id,
        locality=capabilities.locality,
        content=content,
        parsed_output=parsed_output,
        tool_calls=tuple(tool_calls),
        usage=usage,
        latency_ms=latency_ms,
        cost_usd=capabilities.pricing.calculate_cost_usd(usage),
        finish_reason=finish_reason,
    )


class OpenAIAdapter(BaseHttpModelAdapter):
    """Production async HTTP adapter for OpenAI models."""

    def __init__(
        self,
        *,
        api_key: SecretStr,
        model_id: str = "gpt-4.1",
        base_url: str = "https://api.openai.com/v1",
        reasoning_tier: ReasoningTier = "strong",
        max_context_tokens: int = 128_000,
        pricing: ModelPricing | None = None,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.05,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        caps = ModelCapabilities(
            provider_kind="openai",
            model_id=model_id,
            locality="external_cloud",
            max_context_tokens=max_context_tokens,
            reasoning_tier=reasoning_tier,
            supports_tool_calling=True,
            supports_structured_output=True,
            pricing=pricing or ModelPricing(input_cost_per_1m_usd=2.0, output_cost_per_1m_usd=8.0),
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
            "Authorization": f"Bearer {self._api_key.get_secret_value()}",
            "Content-Type": "application/json",
        }

    async def complete(self, request: ModelRequest) -> ModelResponse:
        payload = build_openai_chat_payload(self.capabilities.model_id, request)
        data, latency_ms = await self.post_json_with_retry(
            url=f"{self._base_url}/chat/completions",
            headers=self._headers(),
            payload=payload,
            timeout_seconds=request.timeout_seconds,
        )
        return parse_openai_chat_response(
            data=data,
            request=request,
            capabilities=self.capabilities,
            latency_ms=latency_ms,
        )

    async def health_check(self) -> ProviderHealth:
        return await self.probe_health_endpoint(
            url=f"{self._base_url}/models",
            headers=self._headers(),
        )
