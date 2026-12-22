"""Typed AgentDescriptor, capability, model preference, and health status models."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.evidence import ensure_utc_datetime

RegisteredAgentCategory = Literal["control", "specialist", "execution"]
AgentHealthStatus = Literal["healthy", "degraded", "unhealthy", "offline"]
ReasoningTier = Literal["fast", "balanced", "strong"]

_AGENT_ID_RE = re.compile(r"^agent:(control|specialist|execution):[a-z0-9_]+$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


class ModelPreference(BaseModel):
    """Model routing preference declared by an agent descriptor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    preferred_profile: str = Field(min_length=1, max_length=64)
    reasoning_tier: ReasoningTier = "balanced"
    max_cost_usd_per_turn: float = Field(default=0.10, gt=0.0, le=5.0)
    require_tool_calling: bool = True
    require_local_for_restricted: bool = True

    @model_validator(mode="after")
    def _enforce_restricted_local_invariant(self) -> ModelPreference:
        if not self.require_local_for_restricted:
            msg = "require_local_for_restricted cannot be disabled on AgentDescriptor"
            raise ValueError(msg)
        return self


class AgentDescriptor(BaseModel):
    """Immutable registration contract describing an agent's identity and capabilities."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str
    name: str = Field(min_length=1, max_length=128)
    role: str = Field(min_length=1, max_length=64)
    category: RegisteredAgentCategory
    version: str
    capabilities: tuple[str, ...] = ()
    permitted_skills: tuple[str, ...] = ()
    model_preference: ModelPreference
    input_schema_ref: str = Field(min_length=1, max_length=256)
    output_schema_ref: str = Field(min_length=1, max_length=256)
    max_concurrency: int = Field(default=4, ge=1, le=64)
    description: str = Field(default="", max_length=1024)

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, value: str) -> str:
        if not _AGENT_ID_RE.match(value):
            msg = (
                "agent_id must follow 'agent:<control|specialist|execution>:<snake_name>' "
                f"format: {value!r}"
            )
            raise ValueError(msg)
        return value

    @field_validator("version")
    @classmethod
    def _validate_semver(cls, value: str) -> str:
        if not _SEMVER_RE.match(value):
            msg = f"version must follow SemVer 'MAJOR.MINOR.PATCH': {value!r}"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _validate_category_matches_agent_id(self) -> AgentDescriptor:
        expected_prefix = f"agent:{self.category}:"
        if not self.agent_id.startswith(expected_prefix):
            msg = (
                f"agent_id {self.agent_id!r} category prefix does not match "
                f"declared category {self.category!r}"
            )
            raise ValueError(msg)
        return self


class AgentStatusSnapshot(BaseModel):
    """Point-in-time runtime health and version snapshot for a registered agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    descriptor: AgentDescriptor
    status: AgentHealthStatus
    registered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_heartbeat_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    active_tasks: int = Field(default=0, ge=0)
    version_history: tuple[str, ...] = ()

    @field_validator("registered_at", "last_heartbeat_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)
