"""Execution context carrying scoped identity, budgets, deadlines, and OTel trace context."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from core.schemas.evidence import DataClassification, ensure_utc_datetime


class ExecutionContext(BaseModel):
    """Scoped runtime execution context passed to every agent invocation (Spec 02 §4)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    workflow_id: UUID
    task_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    agent_identity_token: SecretStr
    allowed_scopes: tuple[str, ...] = ()
    data_sensitivity: DataClassification = "internal"
    max_turns: int = Field(default=8, ge=1, le=20)
    max_tool_calls_per_turn: int = Field(default=4, ge=1, le=10)
    schema_validation_retries: int = Field(default=2, ge=0, le=3)
    deadline_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    cost_budget_usd: float = Field(default=1.0, gt=0.0, le=50.0)
    trace_id: str | None = Field(default=None, max_length=64)
    otel_headers: dict[str, str] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    def __repr__(self) -> str:
        return (
            f"ExecutionContext(investigation_id={self.investigation_id!r}, "
            f"workflow_id={self.workflow_id!r}, task_id={self.task_id!r}, "
            f"agent_id={self.agent_id!r}, agent_identity_token='***REDACTED***', "
            f"max_turns={self.max_turns}, deadline_seconds={self.deadline_seconds})"
        )


class WorkingMemoryPort(Protocol):
    """Minimal async interface for per-investigation shared working memory."""

    async def get(self, investigation_id: UUID, key: str) -> Any | None: ...

    async def set(self, investigation_id: UUID, key: str, value: Any) -> None: ...

    async def snapshot(self, investigation_id: UUID) -> dict[str, Any]: ...


class InMemoryWorkingMemory:
    """In-memory per-investigation working memory blackboard for local/test runs."""

    def __init__(self) -> None:
        self._store: dict[UUID, dict[str, Any]] = {}

    async def get(self, investigation_id: UUID, key: str) -> Any | None:
        return self._store.get(investigation_id, {}).get(key)

    async def set(self, investigation_id: UUID, key: str, value: Any) -> None:
        bucket = self._store.setdefault(investigation_id, {})
        bucket[key] = value

    async def snapshot(self, investigation_id: UUID) -> dict[str, Any]:
        return dict(self._store.get(investigation_id, {}))
