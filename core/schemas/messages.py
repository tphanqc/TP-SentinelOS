"""Typed inter-agent message envelopes enforcing hierarchical routing (§3)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.evidence import ensure_utc_datetime

AgentCategory = Literal["control", "specialist", "execution", "governance"]

ALLOWED_HIERARCHY_ROUTES: dict[AgentCategory, frozenset[AgentCategory]] = {
    "control": frozenset({"control", "specialist", "governance", "execution"}),
    "specialist": frozenset({"control", "governance"}),
    "governance": frozenset({"control", "specialist", "execution"}),
    "execution": frozenset({"control", "governance"}),
}


class HierarchyViolationError(ValueError):
    """Raised when an AgentEnvelope attempts an unauthorized cross-tier route."""


def validate_hierarchy_route(
    sender_category: AgentCategory,
    recipient_category: AgentCategory,
    *,
    execution_grant_id: UUID | None = None,
) -> None:
    """Enforce hierarchical multi-agent communication boundaries.

    - Specialists cannot directly invoke Execution agents or peer Specialists.
    - Execution agents cannot chain directly into other Execution agents.
    - Control agents dispatching Execution agents MUST attach an `execution_grant_id`
      issued by the Governance Plane (`AgentTrust`).
    """
    allowed = ALLOWED_HIERARCHY_ROUTES.get(sender_category, frozenset())
    if recipient_category not in allowed:
        msg = (
            f"Forbidden hierarchical route: '{sender_category}' cannot message "
            f"'{recipient_category}'"
        )
        raise HierarchyViolationError(msg)

    if (
        sender_category == "control"
        and recipient_category == "execution"
        and execution_grant_id is None
    ):
        msg = "Control-to-execution dispatch requires an AgentTrust execution_grant_id"
        raise HierarchyViolationError(msg)


class AgentEnvelope(BaseModel):
    """Typed, traceable message envelope between TP-SentinelOS agents and governance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    workflow_id: UUID
    trace_id: str = Field(min_length=16, max_length=64)
    sender_id: str = Field(min_length=1, max_length=128)
    sender_category: AgentCategory
    recipient_id: str = Field(min_length=1, max_length=128)
    recipient_category: AgentCategory
    payload_type: str = Field(min_length=1, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    execution_grant_id: UUID | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _enforce_hierarchy(self) -> AgentEnvelope:
        validate_hierarchy_route(
            self.sender_category,
            self.recipient_category,
            execution_grant_id=self.execution_grant_id,
        )
        return self
