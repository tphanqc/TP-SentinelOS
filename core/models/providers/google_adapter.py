"""Async HTTP adapter for Google Gemini Generative Language API."""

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

_GOOGLE_FINISH_MAP: dict[str, FinishReason] = {
    "STOP": "stop",
    "MAX_TOKENS": "length",
    "SAFETY": "filtered",
    "RECITATION": "filtered",
}


class GoogleGeminiAdapter(BaseHttpModelAdapter):
    """Production async HTTP adapter for Google Gemini models (header-based auth)."""

    def __init__(
        self,
        *,
        api_key: SecretStr,
        model_id: str = "gemini-2.5-pro",
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        reasoning_tier: ReasoningTier = "strong",
        max_context_tokens: int = 1_000_000,
        pricing: ModelPricing | None = None,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.05,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        caps = ModelCapabilities(
            provider_kind="google",
            model_id=model_id,
            locality="external_cloud",
            max_context_tokens=max_context_tokens,
            reasoning_tier=reasoning_tier,
            supports_tool_calling=True,
            supports_structured_output=True,
            pricing=pricing
            or ModelPricing(input_cost_per_1m_usd=1.25, output_cost_per_1m_usd=5.0),
        )
        super().__init__(
            capabilities=caps,
            base_url=base_url,
            max_retries=max_retries,
            base_backoff_seconds=base_backoff_seconds,
            transport=transport,
        )

    def _headers(self) -> dict[str, str]:
        # Keep API key in request header rather than URL query string to prevent log leaks.
        return {
            "x-goog-api-key": self._api_key.get_secret_value(),
            "Content-Type": "application/json",
        }

    def _build_payload(self, request: ModelRequest) -> dict[str, Any]:
        system_parts: list[str] = []
        contents: list[dict[str, Any]] = []
        for msg in request.messages:
            if msg.role == "system":
                system_parts.append(msg.content)
            elif msg.role == "assistant":
                contents.append({"role": "model", "parts": [{"text": msg.content}]})
            else:
                contents.append({"role": "user", "parts": [{"text": msg.content}]})

        generation_config: dict[str, Any] = {
            "temperature": request.temperature,
            "maxOutputTokens": request.max_output_tokens,
        }
        if request.response_json_schema is not None:
            generation_config["responseMimeType"] = "application/json"
            generation_config["responseSchema"] = request.response_json_schema

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": generation_config,
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        if request.tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": tool.name,
                            "description": tool.description,
                            "parameters": tool.input_schema,
                        }
                        for tool in request.tools
                    ]
                }
            ]
        return payload

    async def complete(self, request: ModelRequest) -> ModelResponse:
        payload = self._build_payload(request)
        url = f"{self._base_url}/models/{self.capabilities.model_id}:generateContent"
        data, latency_ms = await self.post_json_with_retry(
            url=url,
            headers=self._headers(),
            payload=payload,
            timeout_seconds=request.timeout_seconds,
        )

        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            msg = "Google Gemini response missing non-empty 'candidates'"
            raise ModelSchemaValidationError(msg)

        candidate = candidates[0]
        parts = candidate.get("content", {}).get("parts")
        if not isinstance(parts, list):
            msg = "Google Gemini candidate missing list 'content.parts'"
            raise ModelSchemaValidationError(msg)

        text_parts: list[str] = []
        tool_calls: list[ToolCallProposal] = []
        for part in parts:
            if not isinstance(part, dict):
                continue
            if "text" in part and isinstance(part["text"], str):
                text_parts.append(part["text"])
            elif "functionCall" in part:
                fc = part["functionCall"]
                if not isinstance(fc, dict):
                    msg = "Google Gemini functionCall part must be an object"
                    raise ModelSchemaValidationError(msg)
                args = fc.get("args", {})
                if not isinstance(args, dict):
                    msg = "Google Gemini functionCall args must be a JSON object"
                    raise ModelSchemaValidationError(msg)
                tool_calls.append(
                    ToolCallProposal(
                        call_id=f"gemini_call_{len(tool_calls) + 1}",
                        tool_name=str(fc.get("name", "")),
                        arguments=args,
                    )
                )

        content = "".join(text_parts)
        parsed_output = (
            parse_and_validate_structured_output(content, request.response_json_schema)
            if request.response_json_schema is not None and not tool_calls
            else None
        )

        raw_usage = data.get("usageMetadata") or {}
        usage = TokenUsage(
            prompt_tokens=int(raw_usage.get("promptTokenCount", 0)),
            completion_tokens=int(raw_usage.get("candidatesTokenCount", 0)),
        )
        raw_finish = str(candidate.get("finishReason") or "STOP")
        finish_reason: FinishReason = (
            "tool_calls" if tool_calls else _GOOGLE_FINISH_MAP.get(raw_finish, "stop")
        )

        return ModelResponse(
            request_id=request.request_id,
            provider_kind="google",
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
            url=f"{self._base_url}/models/{self.capabilities.model_id}",
            headers=self._headers(),
        )
