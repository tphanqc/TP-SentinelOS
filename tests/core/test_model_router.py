"""Unit tests for 8-criteria ModelRouter, §6.3 profiles, circuit breaker, and zero-leak failover."""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest

from core.models import (
    DEFAULT_ROLE_PROFILES,
    ChatMessage,
    CostBudgetExceededError,
    DataEgressBlockedError,
    DeterministicMockAdapter,
    ModelPricing,
    ModelProviderError,
    ModelRateLimitError,
    ModelRequest,
    ModelRouter,
    NoEligibleModelError,
    ToolDefinition,
    get_default_profile,
)


def _req(
    content: str = "Analyze outbound flow 10.20.4.15 -> 198.51.100.77",
    *,
    sensitivity: str = "internal",
    investigation_id: UUID | None = None,
    tools: tuple[ToolDefinition, ...] = (),
) -> ModelRequest:
    return ModelRequest(
        investigation_id=investigation_id or uuid4(),
        agent_id="agent:specialist:network_security",
        messages=(ChatMessage(role="user", content=content),),
        data_sensitivity=sensitivity,  # type: ignore[arg-type]
        tools=tools,
    )


@pytest.mark.unit
def test_default_role_profiles_cover_all_six_reference_roles() -> None:
    """Verify all six §6.3 agent role profiles are configured with expected characteristics."""
    expected_roles = {
        "supervisor",
        "threat_intel",
        "network_analyst",
        "log_classifier",
        "incident_investigator",
        "response_planner",
    }
    assert expected_roles.issubset(DEFAULT_ROLE_PROFILES.keys())
    assert get_default_profile("supervisor").min_reasoning_tier == "strong"
    assert get_default_profile("log_classifier").prefer_low_cost is True
    assert get_default_profile("incident_investigator").min_context_tokens >= 100_000


@pytest.mark.unit
async def test_router_selects_optimal_model_per_role_criteria() -> None:
    """Verify log_classifier picks fast/cheap model while supervisor picks strong model."""
    router = ModelRouter()

    fast_cheap = DeterministicMockAdapter(
        provider_kind="openai",
        model_id="gpt-4.1-mini",
        locality="external_cloud",
        reasoning_tier="fast",
        max_context_tokens=64_000,
        pricing=ModelPricing(input_cost_per_1m_usd=0.40, output_cost_per_1m_usd=1.60),
    )
    strong_long = DeterministicMockAdapter(
        provider_kind="anthropic",
        model_id="claude-sonnet-4",
        locality="external_cloud",
        reasoning_tier="strong",
        max_context_tokens=200_000,
        pricing=ModelPricing(input_cost_per_1m_usd=3.00, output_cost_per_1m_usd=15.00),
    )

    router.register_adapter(fast_cheap, estimated_latency_ms=400.0)
    router.register_adapter(strong_long, estimated_latency_ms=1800.0)

    cls_res = await router.route_and_complete(_req("Classify syslog alert"), role="log_classifier")
    assert cls_res.decision.selected_model_id == "gpt-4.1-mini"
    assert cls_res.decision.fallback_used is False

    sup_res = await router.route_and_complete(_req("Plan multi-agent DAG"), role="supervisor")
    assert sup_res.decision.selected_model_id == "claude-sonnet-4"

    inv_res = await router.route_and_complete(
        _req("Synthesize full forensic timeline"),
        role="incident_investigator",
    )
    assert inv_res.decision.selected_model_id == "claude-sonnet-4"


@pytest.mark.unit
async def test_router_pins_restricted_payloads_to_local_and_never_falls_back_to_cloud() -> None:
    """Verify restricted requests strictly use local models and never leak to cloud on failure."""
    router = ModelRouter()

    cloud_strong = DeterministicMockAdapter(
        provider_kind="openai",
        model_id="gpt-4.1",
        locality="external_cloud",
        reasoning_tier="strong",
        max_context_tokens=128_000,
        pricing=ModelPricing(input_cost_per_1m_usd=2.0, output_cost_per_1m_usd=8.0),
    )
    local_primary = DeterministicMockAdapter(
        provider_kind="local",
        model_id="qwen2.5:32b",
        locality="local",
        reasoning_tier="strong",
        max_context_tokens=64_000,
    )
    local_backup = DeterministicMockAdapter(
        provider_kind="local",
        model_id="llama3.3:70b",
        locality="local",
        reasoning_tier="balanced",
        max_context_tokens=64_000,
    )

    router.register_adapter(cloud_strong, estimated_latency_ms=500.0)
    router.register_adapter(local_primary, estimated_latency_ms=900.0)
    router.register_adapter(local_backup, estimated_latency_ms=1500.0)

    # Normal restricted call -> routes to primary local model
    res1 = await router.route_and_complete(
        _req("Restricted vault credential audit", sensitivity="restricted"),
        role="network_analyst",
    )
    assert res1.decision.locality == "local"
    assert res1.decision.selected_model_id == "qwen2.5:32b"
    assert cloud_strong.recorded_requests == []

    # Primary local fails -> falls over to backup local model (still never touches cloud)
    local_primary.enqueue_error(ModelProviderError("local gpu OOM"))
    res2 = await router.route_and_complete(
        _req("Restricted vault audit 2", sensitivity="restricted"),
        role="network_analyst",
    )
    assert res2.decision.locality == "local"
    assert res2.decision.selected_model_id == "llama3.3:70b"
    assert res2.decision.fallback_used is True
    assert cloud_strong.recorded_requests == []

    # Both local providers fail -> MUST raise DataEgressBlockedError, NEVER leak to cloud
    local_primary.enqueue_error(ModelProviderError("local 1 down"))
    local_backup.enqueue_error(ModelProviderError("local 2 down"))
    with pytest.raises(DataEgressBlockedError, match="refusing fallback to external cloud"):
        await router.route_and_complete(
            _req("Restricted secret dump", sensitivity="restricted"),
            role="network_analyst",
        )
    assert cloud_strong.recorded_requests == []


@pytest.mark.unit
async def test_router_failover_circuit_breaker_redaction_and_budget_guard() -> None:
    """Verify cloud failover, circuit breaker open/cooldown, redaction, and cost budget cap."""
    router = ModelRouter(circuit_failure_threshold=1, circuit_cooldown_seconds=60.0)

    primary = DeterministicMockAdapter(
        provider_kind="openai",
        model_id="gpt-4.1",
        locality="external_cloud",
        reasoning_tier="strong",
        max_context_tokens=128_000,
        pricing=ModelPricing(input_cost_per_1m_usd=2.0, output_cost_per_1m_usd=8.0),
    )
    secondary = DeterministicMockAdapter(
        provider_kind="google",
        model_id="gemini-2.5-pro",
        locality="external_cloud",
        reasoning_tier="strong",
        max_context_tokens=128_000,
        pricing=ModelPricing(input_cost_per_1m_usd=3.0, output_cost_per_1m_usd=10.0),
    )

    router.register_adapter(primary, estimated_latency_ms=400.0)
    router.register_adapter(secondary, estimated_latency_ms=900.0)

    inv_id = uuid4()

    # Fail primary -> triggers automatic failover AND opens primary circuit breaker (threshold=1)
    primary.enqueue_error(ModelRateLimitError("429 rate limited"))

    r1 = await router.route_and_complete(
        _req("Check leaked key sk-proj-supersecret123456789", investigation_id=inv_id),
        role="network_analyst",
        now_mono=100.0,
    )
    assert r1.decision.selected_model_id == "gemini-2.5-pro"
    assert r1.decision.fallback_used is True
    assert r1.decision.redactions_applied >= 1
    assert "sk-proj-supersecret123456789" not in secondary.recorded_requests[0].messages[0].content

    # At t=110.0 (within 60s cooldown), primary's circuit is OPEN and excluded from candidates
    r2 = await router.route_and_complete(
        _req("Second request skips open circuit", investigation_id=inv_id),
        role="network_analyst",
        now_mono=110.0,
    )
    assert r2.decision.selected_model_id == "gemini-2.5-pro"
    assert r2.decision.fallback_used is False
    assert "openai:gpt-4.1" not in r2.decision.candidates_ranked

    # At t=170.0 (after 60s cooldown expires), primary re-enters eligible candidates
    r3 = await router.route_and_complete(
        _req("Third request after cooldown", investigation_id=inv_id),
        role="network_analyst",
        now_mono=170.0,
    )
    assert "openai:gpt-4.1" in r3.decision.candidates_ranked

    # Verify cost meter recorded all 3 completed calls and enforces budget
    summary = router.cost_meter.summarize_investigation(inv_id)
    assert summary.total_requests == 3
    assert summary.total_cost_usd > 0.0

    with pytest.raises(CostBudgetExceededError):
        await router.route_and_complete(
            _req("Over budget call", investigation_id=inv_id),
            role="network_analyst",
            investigation_budget_usd=0.000001,
            now_mono=175.0,
        )


@pytest.mark.unit
async def test_router_filters_by_tool_calling_and_context_window() -> None:
    """Verify models without tool calling or sufficient context window are excluded."""
    router = ModelRouter()
    no_tools_small = DeterministicMockAdapter(
        provider_kind="local",
        model_id="tiny-8k",
        locality="local",
        reasoning_tier="fast",
        max_context_tokens=8_192,
        supports_tool_calling=False,
    )
    router.register_adapter(no_tools_small)

    tool = ToolDefinition(name="ioc_lookup", description="Look up IOC", input_schema={})
    with pytest.raises(NoEligibleModelError):
        await router.route_and_complete(
            _req("Lookup 198.51.100.77", tools=(tool,)),
            role="threat_intel",
        )
