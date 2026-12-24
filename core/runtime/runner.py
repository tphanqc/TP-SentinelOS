"""Bounded sense-think-propose AgentRunner enforcing turn, timeout, and schema guardrails."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from opentelemetry import trace
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from core.configuration.logging import bind_correlation_context
from core.configuration.telemetry import TelemetryRuntime
from core.event_bus.interface import extract_trace_context
from core.models.base import ChatMessage, ModelRequest, ModelSchemaValidationError
from core.models.router import ModelRouter
from core.runtime.agent_base import BaseAgent, ToolGatewayPort
from core.runtime.context import ExecutionContext, InMemoryWorkingMemory, WorkingMemoryPort
from core.schemas.findings import AgentFinding


class AgentExecutionError(RuntimeError):
    """Base runtime error raised when agent execution cannot complete cleanly."""


class AgentTimeoutError(AgentExecutionError):
    """Raised when an agent invocation exceeds `ExecutionContext.deadline_seconds`."""


class AgentSchemaRetryExhaustedError(AgentExecutionError):
    """Raised when model outputs fail `AgentFinding` schema validation after all retries."""


class AgentRunResult(BaseModel):
    """Structured outcome returned by `AgentRunner.run()`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding: AgentFinding
    turns_executed: int = Field(ge=1)
    tool_calls_executed: int = Field(ge=0)
    schema_retries_used: int = Field(ge=0)
    truncated: bool = False
    evidence_refs_collected: tuple[str, ...] = ()
    duration_ms: float = Field(ge=0.0)


class AgentRunner:
    """Executes `BaseAgent` instances inside a bounded, trust-intercepted runtime loop.

    Enforces:
    - Overall deadline timeout (`ExecutionContext.deadline_seconds`).
    - Max turn cap (`ExecutionContext.max_turns`) preventing infinite tool loops.
    - Per-turn tool-call ceiling (`ExecutionContext.max_tool_calls_per_turn`).
    - Mandatory delegation of every tool call through `ToolGatewayPort`.
    - Structured `AgentFinding` validation with bounded schema retry feedback.
    """

    def __init__(
        self,
        *,
        model_router: ModelRouter,
        tool_gateway: ToolGatewayPort,
        working_memory: WorkingMemoryPort | None = None,
        telemetry: TelemetryRuntime | None = None,
    ) -> None:
        self._router = model_router
        self._tool_gateway = tool_gateway
        self._memory: WorkingMemoryPort = (
            working_memory if working_memory is not None else InMemoryWorkingMemory()
        )
        self._tracer: trace.Tracer = (
            telemetry.get_tracer("core.runtime.runner")
            if telemetry is not None
            else trace.get_tracer("core.runtime.runner")
        )

    async def run(
        self,
        agent: BaseAgent,
        context: ExecutionContext,
        task_input: dict[str, Any],
    ) -> AgentRunResult:
        """Run `agent` to produce a validated `AgentFinding` within deadline and turn budgets."""
        parent_ctx = extract_trace_context(context.otel_headers) if context.otel_headers else None
        start = time.perf_counter()

        with (
            self._tracer.start_as_current_span(
                f"agent.run.{agent.descriptor.role}",
                context=parent_ctx,
            ) as span,
            bind_correlation_context(
                investigation_id=str(context.investigation_id),
                workflow_id=str(context.workflow_id),
                agent_id=agent.descriptor.agent_id,
                trace_id=context.trace_id,
            ),
        ):
            span.set_attribute("agent.id", agent.descriptor.agent_id)
            span.set_attribute("agent.role", agent.descriptor.role)
            span.set_attribute("investigation.id", str(context.investigation_id))

            try:
                result = await asyncio.wait_for(
                    self._execute_loop(agent, context, task_input, start),
                    timeout=context.deadline_seconds,
                )
            except TimeoutError as exc:
                span.set_attribute("agent.timeout", True)
                msg = (
                    f"Agent {agent.descriptor.agent_id!r} exceeded deadline of "
                    f"{context.deadline_seconds}s"
                )
                raise AgentTimeoutError(msg) from exc

            span.set_attribute("agent.turns", result.turns_executed)
            span.set_attribute("agent.tool_calls", result.tool_calls_executed)
            span.set_attribute("agent.truncated", result.truncated)
            return result

    async def _execute_loop(
        self,
        agent: BaseAgent,
        context: ExecutionContext,
        task_input: dict[str, Any],
        start_perf: float,
    ) -> AgentRunResult:
        memory_snapshot = await self._memory.snapshot(context.investigation_id)
        messages: list[ChatMessage] = agent.build_initial_messages(
            context, task_input, memory_snapshot
        )
        tools = agent.available_tools(context)
        finding_schema = agent.finding_json_schema()

        turns_executed = 0
        tool_calls_executed = 0
        schema_retries_used = 0
        collected_evidence: list[str] = []

        for _turn in range(context.max_turns):
            turns_executed += 1
            request = ModelRequest(
                investigation_id=context.investigation_id,
                agent_id=agent.descriptor.agent_id,
                messages=tuple(messages),
                tools=tools,
                response_json_schema=finding_schema,
                data_sensitivity=context.data_sensitivity,
                timeout_seconds=min(30.0, context.deadline_seconds),
            )

            try:
                routed = await self._router.route_and_complete(
                    request,
                    profile=agent.routing_profile,
                    investigation_budget_usd=context.cost_budget_usd,
                )
            except ModelSchemaValidationError as exc:
                if schema_retries_used < context.schema_validation_retries:
                    schema_retries_used += 1
                    messages.append(
                        ChatMessage(
                            role="user",
                            content=(
                                f"Your previous output failed JSON schema validation: {exc}. "
                                "Return ONLY a valid JSON object matching the required finding "
                                "schema."
                            ),
                        )
                    )
                    continue
                msg = (
                    f"Agent {agent.descriptor.agent_id!r} exhausted "
                    f"{context.schema_validation_retries} schema validation retries: {exc}"
                )
                raise AgentSchemaRetryExhaustedError(msg) from exc

            response = routed.response

            if response.tool_calls:
                allowed_calls = response.tool_calls[: context.max_tool_calls_per_turn]
                excess_calls = response.tool_calls[context.max_tool_calls_per_turn :]

                for proposal in allowed_calls:
                    tool_calls_executed += 1
                    tool_result = await self._tool_gateway.invoke_tool(
                        context=context,
                        proposal=proposal,
                    )
                    for ref in tool_result.evidence_refs:
                        if ref not in collected_evidence:
                            collected_evidence.append(ref)

                    await self._memory.set(
                        context.investigation_id,
                        f"tool_result:{proposal.call_id}",
                        tool_result.model_dump(mode="json"),
                    )
                    messages.append(
                        ChatMessage(
                            role="tool",
                            tool_call_id=proposal.call_id,
                            name=proposal.tool_name,
                            content=json.dumps(tool_result.model_dump(mode="json"), sort_keys=True),
                        )
                    )

                for dropped in excess_calls:
                    messages.append(
                        ChatMessage(
                            role="tool",
                            tool_call_id=dropped.call_id,
                            name=dropped.tool_name,
                            content=json.dumps(
                                {
                                    "status": "denied",
                                    "error": (
                                        f"Exceeded max_tool_calls_per_turn="
                                        f"{context.max_tool_calls_per_turn}"
                                    ),
                                }
                            ),
                        )
                    )
                continue

            # No tool calls -> validate structured AgentFinding output
            try:
                raw_payload = (
                    response.parsed_output
                    if response.parsed_output is not None
                    else json.loads(response.content)
                )
                if not isinstance(raw_payload, dict):
                    msg = f"Expected JSON object for AgentFinding, got {type(raw_payload).__name__}"
                    raise ValueError(msg)
                finding = agent.parse_finding(
                    context,
                    raw_payload,
                    collected_evidence_refs=tuple(collected_evidence),
                    truncated=False,
                )
            except (ValueError, KeyError, ValidationError) as exc:
                if schema_retries_used < context.schema_validation_retries:
                    schema_retries_used += 1
                    messages.append(ChatMessage(role="assistant", content=response.content))
                    messages.append(
                        ChatMessage(
                            role="user",
                            content=(
                                f"Output failed AgentFinding validation: {exc}. "
                                "Fix the schema errors and return valid JSON."
                            ),
                        )
                    )
                    continue
                msg = (
                    f"Agent {agent.descriptor.agent_id!r} exhausted "
                    f"{context.schema_validation_retries} AgentFinding validation retries: {exc}"
                )
                raise AgentSchemaRetryExhaustedError(msg) from exc

            await self._memory.set(
                context.investigation_id,
                f"finding:{agent.descriptor.agent_id}",
                finding.model_dump(mode="json"),
            )
            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            return AgentRunResult(
                finding=finding,
                turns_executed=turns_executed,
                tool_calls_executed=tool_calls_executed,
                schema_retries_used=schema_retries_used,
                truncated=False,
                evidence_refs_collected=tuple(collected_evidence),
                duration_ms=elapsed_ms,
            )

        # Max turns reached without final synthesis -> return safe truncated partial finding
        partial = AgentFinding(
            investigation_id=context.investigation_id,
            agent_id=agent.descriptor.agent_id,
            agent_role=agent.descriptor.role,
            summary=(
                f"Agent {agent.descriptor.role} reached max_turns={context.max_turns} "
                "before completing synthesis"
            ),
            observed_facts=(),
            evidence_refs=tuple(collected_evidence),
            inferred_conclusions=(),
            confidence=0.25,
            unverified_hypotheses=(
                "Investigation truncated by max_turns guardrail; manual review recommended",
            ),
            recommended_actions=(),
            truncated=True,
        )
        elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
        return AgentRunResult(
            finding=partial,
            turns_executed=turns_executed,
            tool_calls_executed=tool_calls_executed,
            schema_retries_used=schema_retries_used,
            truncated=True,
            evidence_refs_collected=tuple(collected_evidence),
            duration_ms=elapsed_ms,
        )
