"""Unit tests for OpenAI, Anthropic, Google Gemini, Local, and Mock model adapters."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from core.models import (
    AnthropicAdapter,
    ChatMessage,
    DeterministicMockAdapter,
    GoogleGeminiAdapter,
    LocalOpenAICompatibleAdapter,
    ModelProviderError,
    ModelRateLimitError,
    ModelRequest,
    ModelSchemaValidationError,
    OpenAIAdapter,
    ToolCallProposal,
    ToolDefinition,
)

FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["verdict", "confidence"],
    "additionalProperties": False,
    "properties": {
        "verdict": {"type": "string"},
        "confidence": {"type": "number"},
    },
}

FLOW_TOOL = ToolDefinition(
    name="network_flow_analysis",
    description="Analyze Zeek flows for C2 beaconing",
    input_schema={
        "type": "object",
        "properties": {"source_ip": {"type": "string"}},
        "required": ["source_ip"],
    },
)


def _sample_request(
    *,
    tools: tuple[ToolDefinition, ...] = (),
    schema: dict[str, Any] | None = None,
) -> ModelRequest:
    return ModelRequest(
        agent_id="agent:specialist:network_security",
        messages=(
            ChatMessage(role="system", content="You are a SOC analyst."),
            ChatMessage(role="user", content="Investigate 10.20.4.15 -> 198.51.100.77:8443"),
        ),
        tools=tools,
        response_json_schema=schema,
    )


@pytest.mark.unit
async def test_openai_adapter_normalizes_structured_output_tool_calls_and_health() -> None:
    """Verify OpenAIAdapter normalizes structured JSON, tool calls, usage, and health."""
    seen_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("Authorization", ""))
        if request.method == "GET" and request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "gpt-4.1"}]})

        body = json.loads(request.content.decode("utf-8"))
        if "tools" in body:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_oa_1",
                                        "type": "function",
                                        "function": {
                                            "name": "network_flow_analysis",
                                            "arguments": '{"source_ip":"10.20.4.15"}',
                                        },
                                    }
                                ],
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 30},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": '{"verdict":"malicious_c2","confidence":0.93}',
                        },
                    }
                ],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 250},
            },
        )

    adapter = OpenAIAdapter(
        api_key=SecretStr("sk-test-openai-key"),
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(handler),
    )

    health = await adapter.health_check()
    assert health.healthy is True
    assert health.provider_kind == "openai"

    structured_resp = await adapter.complete(_sample_request(schema=FINDING_SCHEMA))
    assert structured_resp.parsed_output == {"verdict": "malicious_c2", "confidence": 0.93}
    assert structured_resp.usage.total_tokens == 1250
    assert structured_resp.cost_usd > 0.0
    assert seen_auth[0] == "Bearer sk-test-openai-key"

    tool_resp = await adapter.complete(_sample_request(tools=(FLOW_TOOL,)))
    assert tool_resp.finish_reason == "tool_calls"
    assert len(tool_resp.tool_calls) == 1
    assert tool_resp.tool_calls[0].tool_name == "network_flow_analysis"
    assert tool_resp.tool_calls[0].arguments == {"source_ip": "10.20.4.15"}


@pytest.mark.unit
async def test_anthropic_adapter_normalizes_system_prompt_and_tool_use() -> None:
    """Verify AnthropicAdapter maps system messages, tool_use blocks, and token usage."""
    captured_payloads: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-api-key"] == "sk-ant-test"
        assert request.headers["anthropic-version"] == "2023-06-01"
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        return httpx.Response(
            200,
            json={
                "stop_reason": "tool_use",
                "content": [
                    {"type": "text", "text": "Checking network flows."},
                    {
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": "network_flow_analysis",
                        "input": {"source_ip": "10.20.4.15"},
                    },
                ],
                "usage": {"input_tokens": 500, "output_tokens": 100},
            },
        )

    adapter = AnthropicAdapter(
        api_key=SecretStr("sk-ant-test"),
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(handler),
    )

    resp = await adapter.complete(_sample_request(tools=(FLOW_TOOL,)))
    assert captured_payloads[0]["system"] == "You are a SOC analyst."
    assert all(m["role"] != "system" for m in captured_payloads[0]["messages"])
    assert resp.provider_kind == "anthropic"
    assert resp.finish_reason == "tool_calls"
    assert resp.tool_calls[0].call_id == "toolu_01"
    assert resp.tool_calls[0].arguments == {"source_ip": "10.20.4.15"}
    assert resp.usage.prompt_tokens == 500
    assert resp.usage.completion_tokens == 100


@pytest.mark.unit
async def test_google_gemini_adapter_uses_header_auth_and_normalizes_function_calls() -> None:
    """Verify GoogleGeminiAdapter avoids query-string keys and parses structured/tool outputs."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-goog-api-key"] == "google-test-key"
        assert "key=" not in str(request.url)
        body = json.loads(request.content.decode("utf-8"))
        if "tools" in body:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "finishReason": "STOP",
                            "content": {
                                "parts": [
                                    {
                                        "functionCall": {
                                            "name": "network_flow_analysis",
                                            "args": {"source_ip": "10.20.4.15"},
                                        }
                                    }
                                ]
                            },
                        }
                    ],
                    "usageMetadata": {"promptTokenCount": 300, "candidatesTokenCount": 40},
                },
            )
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {
                            "parts": [
                                {
                                    "text": (
                                        '```json\n{"verdict":"benign","confidence":0.2}\n```'
                                    )
                                }
                            ]
                        },
                    }
                ],
                "usageMetadata": {"promptTokenCount": 200, "candidatesTokenCount": 20},
            },
        )

    adapter = GoogleGeminiAdapter(
        api_key=SecretStr("google-test-key"),
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(handler),
    )

    resp_json = await adapter.complete(_sample_request(schema=FINDING_SCHEMA))
    assert resp_json.provider_kind == "google"
    assert resp_json.parsed_output == {"verdict": "benign", "confidence": 0.2}

    resp_tool = await adapter.complete(_sample_request(tools=(FLOW_TOOL,)))
    assert resp_tool.finish_reason == "tool_calls"
    assert resp_tool.tool_calls[0].tool_name == "network_flow_analysis"
    assert resp_tool.tool_calls[0].arguments == {"source_ip": "10.20.4.15"}


@pytest.mark.unit
async def test_local_adapter_advertises_local_locality_and_zero_cloud_cost() -> None:
    """Verify LocalOpenAICompatibleAdapter runs at zero cloud cost with locality='local'."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"data": [{"id": "qwen2.5:32b"}]})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": '{"verdict":"restricted_ok","confidence":0.88}',
                        },
                    }
                ],
                "usage": {"prompt_tokens": 400, "completion_tokens": 80},
            },
        )

    adapter = LocalOpenAICompatibleAdapter(
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(handler),
    )
    assert adapter.capabilities.locality == "local"
    assert (await adapter.health_check()).healthy is True

    resp = await adapter.complete(_sample_request(schema=FINDING_SCHEMA))
    assert resp.locality == "local"
    assert resp.cost_usd == 0.0
    assert resp.parsed_output == {"verdict": "restricted_ok", "confidence": 0.88}


@pytest.mark.unit
async def test_http_adapter_retries_transient_503_classifies_429_and_rejects_bad_schema() -> None:
    """Verify retry backoff recovery, 429 rate-limit classification, timeout, and schema guard."""
    attempts = 0

    def flaky_503(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            return httpx.Response(503, text="service temporarily unavailable")
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": '{"verdict":"recovered","confidence":0.75}',
                        },
                    }
                ],
                "usage": {"prompt_tokens": 50, "completion_tokens": 20},
            },
        )

    flaky_adapter = OpenAIAdapter(
        api_key=SecretStr("sk-retry"),
        max_retries=2,
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(flaky_503),
    )
    recovered = await flaky_adapter.complete(_sample_request(schema=FINDING_SCHEMA))
    assert attempts == 3
    assert recovered.parsed_output == {"verdict": "recovered", "confidence": 0.75}

    # Persistent HTTP 429 -> ModelRateLimitError
    rate_limited_adapter = OpenAIAdapter(
        api_key=SecretStr("sk-429"),
        max_retries=1,
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(lambda _req: httpx.Response(429, text="rate limit")),
    )
    with pytest.raises(ModelRateLimitError, match="429"):
        await rate_limited_adapter.complete(_sample_request())

    # Timeout -> ModelProviderError
    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    timeout_adapter = OpenAIAdapter(
        api_key=SecretStr("sk-timeout"),
        max_retries=0,
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(timeout_handler),
    )
    with pytest.raises(ModelProviderError, match="timed out"):
        await timeout_adapter.complete(_sample_request())

    # Compromised / malformed model JSON missing required field -> ModelSchemaValidationError
    bad_schema_adapter = OpenAIAdapter(
        api_key=SecretStr("sk-bad"),
        max_retries=0,
        base_backoff_seconds=0.0,
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": '{"verdict":"missing_confidence"}',
                            },
                        }
                    ]
                },
            )
        ),
    )
    with pytest.raises(ModelSchemaValidationError, match="missing required schema field"):
        await bad_schema_adapter.complete(_sample_request(schema=FINDING_SCHEMA))


@pytest.mark.unit
async def test_deterministic_mock_adapter_scripts_responses_errors_and_schema_checks() -> None:
    """Verify DeterministicMockAdapter queues responses, records calls, and validates schemas."""
    mock = DeterministicMockAdapter(model_id="mock-strong-v1", locality="local")
    mock.enqueue_response(
        content="",
        tool_calls=(
            ToolCallProposal(
                call_id="mock-call-1",
                tool_name="network_flow_analysis",
                arguments={"source_ip": "10.20.4.15"},
            ),
        ),
        finish_reason="tool_calls",
    )
    mock.enqueue_response(content='{"verdict":"confirmed","confidence":0.95}')
    mock.enqueue_error(ModelRateLimitError("simulated 429"))

    r1 = await mock.complete(_sample_request(tools=(FLOW_TOOL,)))
    assert r1.tool_calls[0].call_id == "mock-call-1"

    r2 = await mock.complete(_sample_request(schema=FINDING_SCHEMA))
    assert r2.parsed_output == {"verdict": "confirmed", "confidence": 0.95}

    with pytest.raises(ModelRateLimitError, match="simulated 429"):
        await mock.complete(_sample_request())

    assert len(mock.recorded_requests) == 3
    mock.set_healthy(False)
    assert (await mock.health_check()).healthy is False
