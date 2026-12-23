"""Unit tests for ModelProviderAdapter contracts, DataEgressGuard, and ModelCostMeter."""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from core.models import (
    ChatMessage,
    CostBudgetExceededError,
    DataEgressBlockedError,
    DataEgressGuard,
    DataEgressPolicy,
    ModelCostMeter,
    ModelPricing,
    ModelRequest,
    ModelResponse,
    TokenUsage,
    ToolCallProposal,
)


def _build_request(
    content: str,
    *,
    sensitivity: str = "internal",
    investigation_id: UUID | None = None,
) -> ModelRequest:
    return ModelRequest(
        investigation_id=investigation_id or uuid4(),
        agent_id="agent:specialist:network_security",
        messages=(
            ChatMessage(role="system", content="You are a network security analyst."),
            ChatMessage(role="user", content=content),
        ),
        data_sensitivity=sensitivity,  # type: ignore[arg-type]
    )


@pytest.mark.unit
def test_restricted_payload_is_blocked_externally_but_allowed_locally() -> None:
    """Verify restricted payloads never leave host boundary and force local routing."""
    guard = DataEgressGuard()
    req = _build_request("PCI ledger host 10.20.4.15 crash dump", sensitivity="restricted")

    with pytest.raises(DataEgressBlockedError, match="local model provider"):
        guard.inspect(req, target_locality="external_cloud")

    local_result = guard.inspect(req, target_locality="local")
    assert local_result.allowed is True
    assert local_result.locality_required == "local"
    assert local_result.redactions == ()
    assert local_result.sanitized_request.messages[1].content == req.messages[1].content

    with pytest.raises(ValidationError, match="block_restricted_external"):
        DataEgressPolicy(block_restricted_external=False)


@pytest.mark.unit
def test_egress_guard_redacts_secrets_and_pii_before_external_transmission() -> None:
    """Verify API keys, PEM keys, JWTs, bearer tokens, passwords, and PII are scrubbed."""
    guard = DataEgressGuard(
        DataEgressPolicy(
            custom_patterns={"internal_ticket": r"\bSEC-SECRET-\d{4}\b"},
        )
    )
    sensitive_prompt = (
        "Alert trace: openai=sk-proj-abc1234567890xyz aws=AKIAIOSFODNN7EXAMPLE "
        "auth=Bearer supersecrettoken123456 "
        "jwt=eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZ2VudCJ9.c2lnbmF0dXJlMTIz "
        "db_password=MySecretPass!99 "
        "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49\n-----END PRIVATE KEY----- "
        "user=alice.analyst@corp.example ssn=123-45-6789 ref=SEC-SECRET-4242"
    )
    req = _build_request(sensitive_prompt, sensitivity="confidential")

    result = guard.inspect(req, target_locality="external_cloud")
    assert result.allowed is True
    sanitized = result.sanitized_request.messages[1].content

    for leaked in (
        "sk-proj-abc1234567890xyz",
        "AKIAIOSFODNN7EXAMPLE",
        "supersecrettoken123456",
        "eyJhbGciOiJFZERTQSJ9",
        "MySecretPass!99",
        "MIGHAgEAMBMGByqGSM49",
        "alice.analyst@corp.example",
        "123-45-6789",
        "SEC-SECRET-4242",
    ):
        assert leaked not in sanitized

    categories = {finding.category for finding in result.redactions}
    assert {
        "private_key",
        "aws_key",
        "api_key",
        "jwt",
        "bearer_token",
        "password",
        "ssn",
        "email",
        "custom",
    }.issubset(categories)
    assert all(finding.message_index == 1 for finding in result.redactions)


@pytest.mark.unit
def test_egress_guard_strict_secret_blocking_rejects_external_request() -> None:
    """Verify strict secret-blocking mode raises DataEgressBlockedError on secret hit."""
    guard = DataEgressGuard(DataEgressPolicy(block_if_secrets_found_external=True))
    req = _build_request("Leak test with ghp_1234567890abcdefghijkl", sensitivity="internal")

    with pytest.raises(DataEgressBlockedError, match="api_key"):
        guard.inspect(req, target_locality="external_cloud")


@pytest.mark.unit
def test_model_pricing_and_per_investigation_cost_meter() -> None:
    """Verify token pricing calculation, per-investigation aggregation, and budget enforcement."""
    pricing = ModelPricing(input_cost_per_1m_usd=2.50, output_cost_per_1m_usd=10.00)
    usage1 = TokenUsage(prompt_tokens=100_000, completion_tokens=10_000)
    cost1 = pricing.calculate_cost_usd(usage1)
    assert cost1 == pytest.approx(0.35)

    inv_a = uuid4()
    inv_b = uuid4()
    meter = ModelCostMeter()

    resp1 = ModelResponse(
        request_id=uuid4(),
        provider_kind="openai",
        model_id="gpt-4.1",
        locality="external_cloud",
        content="Initial triage complete",
        tool_calls=(
            ToolCallProposal(
                call_id="call-1",
                tool_name="network_flow_analysis",
                arguments={"src_ip": "10.20.4.15"},
            ),
        ),
        usage=usage1,
        latency_ms=420.0,
        cost_usd=cost1,
        finish_reason="tool_calls",
    )
    resp2 = ModelResponse(
        request_id=uuid4(),
        provider_kind="anthropic",
        model_id="claude-sonnet-4",
        locality="external_cloud",
        content="Evidence synthesized",
        usage=TokenUsage(prompt_tokens=50_000, completion_tokens=5_000),
        latency_ms=580.0,
        cost_usd=0.225,
        finish_reason="stop",
    )
    resp_other = ModelResponse(
        request_id=uuid4(),
        provider_kind="local",
        model_id="qwen2.5-32b",
        locality="local",
        content="Restricted analysis",
        usage=TokenUsage(prompt_tokens=20_000, completion_tokens=2_000),
        latency_ms=300.0,
        cost_usd=0.0,
    )

    meter.record(resp1, investigation_id=inv_a, agent_id="agent:specialist:network_security")
    meter.record(resp2, investigation_id=inv_a, agent_id="agent:control:supervisor")
    meter.record(resp_other, investigation_id=inv_b, agent_id="agent:specialist:endpoint_security")

    summary_a = meter.summarize_investigation(inv_a)
    assert summary_a.total_requests == 2
    assert summary_a.prompt_tokens == 150_000
    assert summary_a.completion_tokens == 15_000
    assert summary_a.total_tokens == 165_000
    assert summary_a.total_cost_usd == pytest.approx(0.575)
    assert summary_a.average_latency_ms == pytest.approx(500.0)
    assert summary_a.cost_by_agent["agent:specialist:network_security"] == pytest.approx(0.35)
    assert summary_a.cost_by_model["claude-sonnet-4"] == pytest.approx(0.225)
    assert meter.total_cost_usd() == pytest.approx(0.575)

    # Budget check passes when under ceiling, raises when exceeded
    assert meter.check_budget(inv_a, budget_usd=1.00) == pytest.approx(0.425)
    with pytest.raises(CostBudgetExceededError, match="exceeded budget"):
        meter.check_budget(inv_a, budget_usd=0.50)
