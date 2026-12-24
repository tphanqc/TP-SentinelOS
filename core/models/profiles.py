"""Default model routing profiles for §6.3 TP-SentinelOS agent roles."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.models.base import ReasoningTier

TaskComplexity = Literal["low", "medium", "high"]


class RoutingProfile(BaseModel):
    """Multi-criteria model selection profile tuned to an agent role or task."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    profile_name: str = Field(min_length=1, max_length=64)
    task_complexity: TaskComplexity = "medium"
    min_reasoning_tier: ReasoningTier = "balanced"
    min_context_tokens: int = Field(default=8_192, ge=1_024)
    latency_sla_ms: float = Field(default=5_000.0, gt=0.0)
    max_input_cost_per_1m_usd: float = Field(default=15.0, ge=0.0)
    require_tool_calling: bool = True
    require_structured_output: bool = True
    prefer_low_cost: bool = False
    description: str = Field(default="", max_length=512)


DEFAULT_ROLE_PROFILES: dict[str, RoutingProfile] = {
    "supervisor": RoutingProfile(
        profile_name="supervisor",
        task_complexity="high",
        min_reasoning_tier="strong",
        min_context_tokens=64_000,
        latency_sla_ms=8_000.0,
        max_input_cost_per_1m_usd=15.0,
        require_tool_calling=True,
        require_structured_output=True,
        prefer_low_cost=False,
        description="Strong reasoning and planning for multi-agent coordination",
    ),
    "threat_intel": RoutingProfile(
        profile_name="threat_intel",
        task_complexity="medium",
        min_reasoning_tier="balanced",
        min_context_tokens=16_384,
        latency_sla_ms=2_500.0,
        max_input_cost_per_1m_usd=5.0,
        require_tool_calling=True,
        require_structured_output=True,
        prefer_low_cost=False,
        description="Fast structured reasoning for IOC and campaign enrichment",
    ),
    "network_analyst": RoutingProfile(
        profile_name="network_analyst",
        task_complexity="high",
        min_reasoning_tier="strong",
        min_context_tokens=32_768,
        latency_sla_ms=6_000.0,
        max_input_cost_per_1m_usd=10.0,
        require_tool_calling=True,
        require_structured_output=True,
        prefer_low_cost=False,
        description="Strong technical reasoning for network traffic and ACL analysis",
    ),
    "log_classifier": RoutingProfile(
        profile_name="log_classifier",
        task_complexity="low",
        min_reasoning_tier="fast",
        min_context_tokens=8_192,
        latency_sla_ms=1_500.0,
        max_input_cost_per_1m_usd=2.0,
        require_tool_calling=False,
        require_structured_output=True,
        prefer_low_cost=True,
        description="Fast, low-cost inference for high-volume alert/log classification",
    ),
    "incident_investigator": RoutingProfile(
        profile_name="incident_investigator",
        task_complexity="high",
        min_reasoning_tier="strong",
        min_context_tokens=100_000,
        latency_sla_ms=10_000.0,
        max_input_cost_per_1m_usd=15.0,
        require_tool_calling=False,
        require_structured_output=True,
        prefer_low_cost=False,
        description="High-quality multi-source evidence synthesis and timeline reporting",
    ),
    "response_planner": RoutingProfile(
        profile_name="response_planner",
        task_complexity="high",
        min_reasoning_tier="strong",
        min_context_tokens=32_768,
        latency_sla_ms=6_000.0,
        max_input_cost_per_1m_usd=15.0,
        require_tool_calling=True,
        require_structured_output=True,
        prefer_low_cost=False,
        description="Strong reasoning with constrained remediation tool proposals",
    ),
}


def get_default_profile(role: str) -> RoutingProfile:
    """Return the built-in §6.3 `RoutingProfile` for `role`, or a safe balanced default."""
    normalized = role.strip().lower()
    if normalized in DEFAULT_ROLE_PROFILES:
        return DEFAULT_ROLE_PROFILES[normalized]
    return RoutingProfile(
        profile_name=normalized or "default",
        task_complexity="medium",
        min_reasoning_tier="balanced",
        min_context_tokens=16_384,
        latency_sla_ms=5_000.0,
    )
