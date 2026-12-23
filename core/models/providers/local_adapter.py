"""Async HTTP adapter for Local OpenAI-compatible inference servers (Ollama / vLLM)."""

from __future__ import annotations

import httpx
from pydantic import SecretStr

from core.models.base import (
    ModelCapabilities,
    ModelPricing,
    ModelRequest,
    ModelResponse,
    ProviderHealth,
    ReasoningTier,
)
from core.models.providers._http_base import BaseHttpModelAdapter
from core.models.providers.openai_adapter import (
    build_openai_chat_payload,
    parse_openai_chat_response,
)


class LocalOpenAICompatibleAdapter(BaseHttpModelAdapter):
    """Local model adapter (Ollama / vLLM) authorized to process `restricted` payloads."""

    def __init__(
        self,
        *,
        model_id: str = "qwen2.5:32b",
        base_url: str = "http://127.0.0.1:11434/v1",
        api_key: SecretStr | None = None,
        reasoning_tier: ReasoningTier = "balanced",
        max_context_tokens: int = 32_768,
        supports_tool_calling: bool = True,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.05,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        caps = ModelCapabilities(
            provider_kind="local",
            model_id=model_id,
            locality="local",
            max_context_tokens=max_context_tokens,
            reasoning_tier=reasoning_tier,
            supports_tool_calling=supports_tool_calling,
            supports_structured_output=True,
            pricing=ModelPricing(input_cost_per_1m_usd=0.0, output_cost_per_1m_usd=0.0),
        )
        super().__init__(
            capabilities=caps,
            base_url=base_url,
            max_retries=max_retries,
            base_backoff_seconds=base_backoff_seconds,
            transport=transport,
        )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key is not None:
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"
        return headers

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
