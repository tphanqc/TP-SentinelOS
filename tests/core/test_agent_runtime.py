"""Unit tests for ExecutionContext, BaseAgent, ToolGatewayPort, and AgentRunner guardrails."""

from __future__ import annotations

import asyncio
import json
from typing import Any
from uuid import uuid4

import pytest
from pydantic import SecretStr

from core.agent_registry import AgentDescriptor, ModelPreference
from core.configuration import configure_telemetry, load_settings
from core.models import (
    DeterministicMockAdapter,
    ModelRouter,
    ToolCallProposal,
    ToolDefinition,
)
from core.runtime import (
    AgentRunner,
    AgentSchemaRetryExhaustedError,
    AgentTimeoutError,
    BaseAgent,
    ExecutionContext,
    InMemoryWorkingMemory,
    ToolExecutionResult,
)
from core.schemas import compute_sha256


class _NetworkAnalystTestAgent(BaseAgent):
    def system_prompt(self, context: ExecutionContext) -> str:
        return "Analyze network telemetry and emit evidence-backed findings."

    def available_tools(self, context: ExecutionContext) -> tuple[ToolDefinition, ...]:
        return (
            ToolDefinition(
                name="network_flow_analysis",
                description="Inspect Zeek flows",
                input_schema={"type": "object", "properties": {"src_ip": {"type": "string"}}},
            ),
        )


class _StubToolGateway:
    def __init__(self, *, delay_seconds: float = 0.0, evidence_ref: str) -> None:
        self._delay = delay_seconds
        self._evidence_ref = evidence_ref
        self.calls: list[tuple[str, ToolCallProposal]] = []

    async def invoke_tool(
        self,
        *,
        context: ExecutionContext,
        proposal: ToolCallProposal,
    ) -> ToolExecutionResult:
        self.calls.append((context.agent_id, proposal))
        if self._delay > 0:
            await asyncio.sleep(self._delay)
        return ToolExecutionResult(
            call_id=proposal.call_id,
            tool_name=proposal.tool_name,
            status="succeeded",
            output={"beacon_interval_sec": 60, "dst_ip": "198.51.100.77"},
            evidence_refs=(self._evidence_ref,),
        )


def _make_agent() -> _NetworkAnalystTestAgent:
    descriptor = AgentDescriptor(
        agent_id="agent:specialist:network_security",
        name="Network Security Agent",
        role="network_security",
        category="specialist",
        version="1.0.0",
        capabilities=("network.flow.analysis",),
        permitted_skills=("network_flow_analysis",),
        model_preference=ModelPreference(preferred_profile="network_analyst"),
        input_schema_ref="core.schemas.messages:AgentEnvelope",
        output_schema_ref="core.schemas.findings:AgentFinding",
    )
    return _NetworkAnalystTestAgent(descriptor)


def _make_context(
    *,
    max_turns: int = 8,
    max_tool_calls_per_turn: int = 4,
    schema_validation_retries: int = 2,
    deadline_seconds: float = 30.0,
) -> ExecutionContext:
    return ExecutionContext(
        investigation_id=uuid4(),
        workflow_id=uuid4(),
        task_id="task-net-01",
        agent_id="agent:specialist:network_security",
        agent_identity_token=SecretStr("eyJhbGciOiJFZERTQSJ9.scoped.token"),
        allowed_scopes=("network.flow.read",),
        max_turns=max_turns,
        max_tool_calls_per_turn=max_tool_calls_per_turn,
        schema_validation_retries=schema_validation_retries,
        deadline_seconds=deadline_seconds,
    )


def _valid_finding_json(evidence_ref: str) -> str:
    payload: dict[str, Any] = {
        "summary": "Corroborated periodic C2 beacon from 10.20.4.15 to 198.51.100.77:8443",
        "observed_facts": [
            {
                "statement": "Zeek observed 60s periodic TLS connections to 198.51.100.77:8443",
                "evidence_refs": [evidence_ref],
                "source_tool": "zeek",
            }
        ],
        "evidence_refs": [evidence_ref],
        "inferred_conclusions": ["Host 10.20.4.15 is likely beaconing to external C2"],
        "confidence": 0.91,
        "unverified_hypotheses": ["Persistence mechanism not yet confirmed on host"],
        "recommended_actions": [],
    }
    return json.dumps(payload)


@pytest.mark.unit
async def test_agent_runner_executes_tool_via_gateway_synthesizes_finding_and_traces() -> None:
    """Verify full sense-think-propose loop delegates tools via gateway and records OTel spans."""
    ctx = _make_context()
    assert "eyJhbGciOiJFZERTQSJ9" not in repr(ctx)

    ev_ref = compute_sha256("zeek flow evidence")
    mock_adapter = DeterministicMockAdapter(
        provider_kind="local",
        model_id="mock-net-v1",
        locality="local",
        reasoning_tier="strong",
    )
    mock_adapter.enqueue_response(
        content="",
        tool_calls=(
            ToolCallProposal(
                call_id="call-1",
                tool_name="network_flow_analysis",
                arguments={"src_ip": "10.20.4.15"},
            ),
        ),
        finish_reason="tool_calls",
    )
    mock_adapter.enqueue_response(content=_valid_finding_json(ev_ref))

    router = ModelRouter()
    router.register_adapter(mock_adapter)
    gateway = _StubToolGateway(evidence_ref=ev_ref)
    memory = InMemoryWorkingMemory()
    telemetry = configure_telemetry(load_settings(env="test"), in_memory=True)

    try:
        runner = AgentRunner(
            model_router=router,
            tool_gateway=gateway,
            working_memory=memory,
            telemetry=telemetry,
        )
        result = await runner.run(_make_agent(), ctx, {"source_ip": "10.20.4.15"})

        assert result.truncated is False
        assert result.turns_executed == 2
        assert result.tool_calls_executed == 1
        assert result.schema_retries_used == 0
        assert result.finding.confidence == 0.91
        assert ev_ref in result.finding.evidence_refs
        assert len(gateway.calls) == 1
        assert gateway.calls[0][1].tool_name == "network_flow_analysis"

        # Verify working memory persisted tool result and final finding
        snapshot = await memory.snapshot(ctx.investigation_id)
        assert "tool_result:call-1" in snapshot
        assert "finding:agent:specialist:network_security" in snapshot

        # Verify OpenTelemetry span recorded
        spans = telemetry.finished_spans()
        assert len(spans) == 1
        assert spans[0].name == "agent.run.network_security"
        assert spans[0].attributes is not None
        assert spans[0].attributes["agent.turns"] == 2
    finally:
        telemetry.shutdown()


@pytest.mark.unit
async def test_agent_runner_enforces_max_turns_and_tool_calls_per_turn_guardrails() -> None:
    """Verify infinite tool loops terminate cleanly at max_turns and excess calls are capped."""
    ev_ref = compute_sha256("loop evidence")
    mock_adapter = DeterministicMockAdapter(
        provider_kind="local",
        model_id="mock-loop-v1",
        locality="local",
        reasoning_tier="strong",
    )
    # Turn 1 proposes 4 tool calls (capped to 2), turns 2 & 3 keep proposing 1 tool call each
    mock_adapter.enqueue_response(
        content="",
        tool_calls=tuple(
            ToolCallProposal(
                call_id=f"c-{i}",
                tool_name="network_flow_analysis",
                arguments={"src_ip": "10.20.4.15"},
            )
            for i in range(4)
        ),
        finish_reason="tool_calls",
    )
    for turn in (2, 3):
        mock_adapter.enqueue_response(
            content="",
            tool_calls=(
                ToolCallProposal(
                    call_id=f"loop-{turn}",
                    tool_name="network_flow_analysis",
                    arguments={"src_ip": "10.20.4.15"},
                ),
            ),
            finish_reason="tool_calls",
        )

    router = ModelRouter()
    router.register_adapter(mock_adapter)
    gateway = _StubToolGateway(evidence_ref=ev_ref)
    runner = AgentRunner(model_router=router, tool_gateway=gateway)

    ctx = _make_context(max_turns=3, max_tool_calls_per_turn=2)
    result = await runner.run(_make_agent(), ctx, {"source_ip": "10.20.4.15"})

    assert result.truncated is True
    assert result.finding.truncated is True
    assert result.turns_executed == 3
    # Turn 1 executed 2 (capped from 4), turns 2 and 3 executed 1 each = 4 total
    assert result.tool_calls_executed == 4
    assert len(gateway.calls) == 4
    assert result.finding.confidence <= 0.5
    assert ev_ref in result.finding.evidence_refs


@pytest.mark.unit
async def test_agent_runner_schema_validation_retries_recover_and_exhaust() -> None:
    """Verify invalid finding outputs trigger bounded retry feedback before failing."""
    ev_ref = compute_sha256("retry evidence")

    # Case 1: Invalid JSON -> AgentFinding confidence violation -> valid on 3rd turn
    mock_recover = DeterministicMockAdapter(
        provider_kind="local",
        model_id="mock-retry-ok",
        locality="local",
        reasoning_tier="strong",
    )
    mock_recover.enqueue_response(content="not-valid-json-at-all")
    mock_recover.enqueue_response(
        content=json.dumps(
            {
                "summary": "High confidence without facts should fail validation",
                "observed_facts": [],
                "evidence_refs": [],
                "inferred_conclusions": ["Guess"],
                "confidence": 0.95,
                "unverified_hypotheses": [],
                "recommended_actions": [],
            }
        )
    )
    mock_recover.enqueue_response(content=_valid_finding_json(ev_ref))

    router1 = ModelRouter()
    router1.register_adapter(mock_recover)
    runner1 = AgentRunner(model_router=router1, tool_gateway=_StubToolGateway(evidence_ref=ev_ref))

    recovered = await runner1.run(
        _make_agent(),
        _make_context(max_turns=5, schema_validation_retries=2),
        {"source_ip": "10.20.4.15"},
    )
    assert recovered.schema_retries_used == 2
    assert recovered.finding.confidence == 0.91

    # Case 2: Exhausts schema_validation_retries=1 -> AgentSchemaRetryExhaustedError
    mock_fail = DeterministicMockAdapter(
        provider_kind="local",
        model_id="mock-retry-fail",
        locality="local",
        reasoning_tier="strong",
    )
    mock_fail.enqueue_response(content="bad json 1")
    mock_fail.enqueue_response(content="bad json 2")

    router2 = ModelRouter()
    router2.register_adapter(mock_fail)
    runner2 = AgentRunner(model_router=router2, tool_gateway=_StubToolGateway(evidence_ref=ev_ref))

    with pytest.raises(AgentSchemaRetryExhaustedError, match="exhausted 1"):
        await runner2.run(
            _make_agent(),
            _make_context(max_turns=5, schema_validation_retries=1),
            {"source_ip": "10.20.4.15"},
        )


@pytest.mark.unit
async def test_agent_runner_enforces_deadline_timeout() -> None:
    """Verify slow execution exceeding deadline_seconds raises AgentTimeoutError."""
    ev_ref = compute_sha256("slow evidence")
    mock_adapter = DeterministicMockAdapter(
        provider_kind="local",
        model_id="mock-timeout",
        locality="local",
        reasoning_tier="strong",
    )
    mock_adapter.enqueue_response(
        content="",
        tool_calls=(
            ToolCallProposal(
                call_id="slow-1",
                tool_name="network_flow_analysis",
                arguments={"src_ip": "10.20.4.15"},
            ),
        ),
        finish_reason="tool_calls",
    )

    router = ModelRouter()
    router.register_adapter(mock_adapter)
    slow_gateway = _StubToolGateway(delay_seconds=0.25, evidence_ref=ev_ref)
    runner = AgentRunner(model_router=router, tool_gateway=slow_gateway)

    with pytest.raises(AgentTimeoutError, match="exceeded deadline"):
        await runner.run(
            _make_agent(),
            _make_context(deadline_seconds=0.05),
            {"source_ip": "10.20.4.15"},
        )
