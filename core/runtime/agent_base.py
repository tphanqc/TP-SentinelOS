"""BaseAgent execution contract and strictly intercepted ToolGatewayPort."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from core.agent_registry.models import AgentDescriptor
from core.models.base import ChatMessage, ToolCallProposal, ToolDefinition
from core.models.profiles import RoutingProfile, get_default_profile
from core.runtime.context import ExecutionContext
from core.schemas.actions import ProposedAction
from core.schemas.findings import AgentFinding, ObservedFact

ToolInvocationStatus = Literal["succeeded", "denied", "approval_required", "error"]


class ToolExecutionResult(BaseModel):
    """Normalized outcome returned by `ToolGatewayPort` after AgentTrust authorization."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    call_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    status: ToolInvocationStatus
    output: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()
    error: str | None = None
    approval_id: str | None = None


class ToolGatewayPort(Protocol):
    """Abstract port delegating every agent tool request to AgentTrust + ToolExecutor."""

    async def invoke_tool(
        self,
        *,
        context: ExecutionContext,
        proposal: ToolCallProposal,
    ) -> ToolExecutionResult:
        """Authorize via AgentTrust and execute if granted; never bypass governance."""
        ...


AGENT_FINDING_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "summary",
        "observed_facts",
        "evidence_refs",
        "inferred_conclusions",
        "confidence",
        "unverified_hypotheses",
        "recommended_actions",
    ],
    "additionalProperties": False,
    "properties": {
        "summary": {"type": "string"},
        "observed_facts": {"type": "array"},
        "evidence_refs": {"type": "array"},
        "inferred_conclusions": {"type": "array"},
        "confidence": {"type": "number"},
        "unverified_hypotheses": {"type": "array"},
        "recommended_actions": {"type": "array"},
    },
}


class BaseAgent(ABC):
    """Base execution harness for Control, Domain Specialist, and Execution agents."""

    def __init__(
        self,
        descriptor: AgentDescriptor,
        *,
        routing_profile: RoutingProfile | None = None,
    ) -> None:
        self._descriptor = descriptor
        self._routing_profile = routing_profile or get_default_profile(
            descriptor.model_preference.preferred_profile
        )

    @property
    def descriptor(self) -> AgentDescriptor:
        return self._descriptor

    @property
    def routing_profile(self) -> RoutingProfile:
        return self._routing_profile

    @abstractmethod
    def system_prompt(self, context: ExecutionContext) -> str:
        """Return role-specific system instructions for this agent."""

    def available_tools(self, context: ExecutionContext) -> tuple[ToolDefinition, ...]:
        """Return tool definitions this agent may propose (filtered by `ToolGatewayPort`)."""
        return ()

    def build_initial_messages(
        self,
        context: ExecutionContext,
        task_input: dict[str, Any],
        memory_snapshot: dict[str, Any],
    ) -> list[ChatMessage]:
        """Construct the initial prompt conversation combining task input and working memory."""
        user_payload = {
            "task_id": context.task_id,
            "investigation_id": str(context.investigation_id),
            "task_input": task_input,
            "working_memory": memory_snapshot,
        }
        return [
            ChatMessage(role="system", content=self.system_prompt(context)),
            ChatMessage(role="user", content=json.dumps(user_payload, sort_keys=True, default=str)),
        ]

    def finding_json_schema(self) -> dict[str, Any]:
        """Return canonical JSON Schema for structured `AgentFinding` output."""
        return AGENT_FINDING_OUTPUT_SCHEMA

    def parse_finding(
        self,
        context: ExecutionContext,
        raw_payload: dict[str, Any],
        *,
        collected_evidence_refs: tuple[str, ...] = (),
        truncated: bool = False,
    ) -> AgentFinding:
        """Validate structured LLM JSON output into a strict §3.2 `AgentFinding`."""
        raw_facts = raw_payload.get("observed_facts", [])
        observed_facts = tuple(ObservedFact.model_validate(item) for item in raw_facts)

        declared_refs = list(raw_payload.get("evidence_refs", []))
        for ref in collected_evidence_refs:
            if ref not in declared_refs:
                declared_refs.append(ref)

        raw_actions = raw_payload.get("recommended_actions", [])
        recommended_actions: list[ProposedAction] = []
        for raw_act in raw_actions:
            act_dict = dict(raw_act)
            act_dict.setdefault("investigation_id", str(context.investigation_id))
            act_dict.setdefault("proposed_by", self.descriptor.agent_id)
            recommended_actions.append(ProposedAction.model_validate(act_dict))

        return AgentFinding(
            investigation_id=context.investigation_id,
            agent_id=self.descriptor.agent_id,
            agent_role=self.descriptor.role,
            summary=str(raw_payload["summary"]),
            observed_facts=observed_facts,
            evidence_refs=tuple(declared_refs),
            inferred_conclusions=tuple(str(x) for x in raw_payload.get("inferred_conclusions", [])),
            confidence=float(raw_payload["confidence"]),
            unverified_hypotheses=tuple(
                str(x) for x in raw_payload.get("unverified_hypotheses", [])
            ),
            recommended_actions=tuple(recommended_actions),
            truncated=truncated,
        )
