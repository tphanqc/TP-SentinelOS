"""Durable workflow state enumeration and atomic PostgreSQL/SQLite checkpoint store."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

from core.schemas.evidence import canonical_json_bytes, compute_sha256, ensure_utc_datetime
from core.storage.db import DatabaseManager
from core.storage.models import WorkflowCheckpointORM
from core.storage.repositories import AsyncUnitOfWork


class WorkflowState(StrEnum):
    """Canonical investigation and response workflow lifecycle states (§3.2, Spec 02)."""

    CREATED = "CREATED"
    PLANNING = "PLANNING"
    INVESTIGATING = "INVESTIGATING"
    CORRELATING = "CORRELATING"
    RISK_ASSESSING = "RISK_ASSESSING"
    PLANNING_RESPONSE = "PLANNING_RESPONSE"
    AWAITING_TRUST = "AWAITING_TRUST"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"
    ROLLED_BACK = "ROLLED_BACK"
    FAILED = "FAILED"


TERMINAL_STATES: frozenset[WorkflowState] = frozenset(
    {WorkflowState.COMPLETED, WorkflowState.FAILED}
)
PAUSED_STATES: frozenset[WorkflowState] = frozenset({WorkflowState.AWAITING_APPROVAL})
NON_IDEMPOTENT_STATES: frozenset[WorkflowState] = frozenset({WorkflowState.EXECUTING})


class CheckpointIntegrityError(RuntimeError):
    """Raised when a stored workflow checkpoint hash fails verification."""


class WorkflowCheckpointRecord(BaseModel):
    """Immutable snapshot of a persisted workflow checkpoint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workflow_run_id: UUID
    step_index: int = Field(ge=0)
    state: WorkflowState
    idempotency_key: str = Field(min_length=1, max_length=128)
    context: dict[str, Any] = Field(default_factory=dict)
    state_hash: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class WorkflowRunSnapshot(BaseModel):
    """Current durable view of a workflow run and its latest checkpoint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workflow_run_id: UUID
    investigation_id: UUID
    workflow_type: str
    current_state: WorkflowState
    status: str
    step_index: int = Field(ge=0)
    context: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("updated_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


def compute_checkpoint_hash(
    *,
    workflow_run_id: UUID,
    step_index: int,
    state: WorkflowState,
    context: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 digest of a workflow checkpoint payload."""
    return compute_sha256(
        canonical_json_bytes(
            {
                "context": context,
                "state": state.value,
                "step_index": step_index,
                "workflow_run_id": str(workflow_run_id),
            }
        )
    )


def _derive_run_status(state: WorkflowState) -> str:
    if state == WorkflowState.COMPLETED:
        return "COMPLETED"
    if state == WorkflowState.FAILED:
        return "FAILED"
    if state in PAUSED_STATES:
        return "PAUSED"
    return "RUNNING"


def _to_checkpoint_record(row: WorkflowCheckpointORM) -> WorkflowCheckpointRecord:
    ts = row.created_at
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return WorkflowCheckpointRecord(
        workflow_run_id=UUID(row.workflow_run_id),
        step_index=row.step_index,
        state=WorkflowState(row.state),
        idempotency_key=row.idempotency_key,
        context=dict(row.context_json),
        state_hash=row.state_hash,
        created_at=ts,
    )


class CheckpointStore:
    """Persists durable workflow runs and atomic checkpoints via `AsyncUnitOfWork`."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    async def create_run(
        self,
        *,
        investigation_id: UUID,
        workflow_type: str = "investigation",
        initial_context: dict[str, Any] | None = None,
        run_id: UUID | None = None,
    ) -> WorkflowRunSnapshot:
        """Create a workflow run and atomically persist its initial `CREATED` checkpoint."""
        ctx = dict(initial_context or {})
        async with AsyncUnitOfWork(self._db) as uow:
            run = await uow.workflows.create_run(
                investigation_id=investigation_id,
                workflow_type=workflow_type,
                current_state=WorkflowState.CREATED.value,
                status="RUNNING",
                run_id=run_id,
            )
            run_uuid = UUID(run.id)
            state_hash = compute_checkpoint_hash(
                workflow_run_id=run_uuid,
                step_index=0,
                state=WorkflowState.CREATED,
                context=ctx,
            )
            await uow.workflows.add_checkpoint(
                workflow_run_id=run_uuid,
                step_index=0,
                state=WorkflowState.CREATED.value,
                idempotency_key=f"{run_uuid}:step:0:{WorkflowState.CREATED.value}",
                context=ctx,
                state_hash=state_hash,
                run_status="RUNNING",
            )
            updated_at = run.updated_at
            if updated_at.tzinfo is None:
                updated_at = updated_at.replace(tzinfo=UTC)

        return WorkflowRunSnapshot(
            workflow_run_id=run_uuid,
            investigation_id=investigation_id,
            workflow_type=workflow_type,
            current_state=WorkflowState.CREATED,
            status="RUNNING",
            step_index=0,
            context=ctx,
            updated_at=updated_at,
        )

    async def save_checkpoint(
        self,
        *,
        workflow_run_id: UUID,
        step_index: int,
        state: WorkflowState,
        idempotency_key: str,
        context: dict[str, Any],
    ) -> WorkflowCheckpointRecord:
        """Persist a checkpoint atomically; idempotent if `idempotency_key` already exists."""
        ctx_copy = dict(context)
        state_hash = compute_checkpoint_hash(
            workflow_run_id=workflow_run_id,
            step_index=step_index,
            state=state,
            context=ctx_copy,
        )
        run_status = _derive_run_status(state)

        async with AsyncUnitOfWork(self._db) as uow:
            existing_stmt = select(WorkflowCheckpointORM).where(
                WorkflowCheckpointORM.idempotency_key == idempotency_key
            )
            existing = (await uow.session.execute(existing_stmt)).scalar_one_or_none()
            if existing is not None:
                return _to_checkpoint_record(existing)

            row = await uow.workflows.add_checkpoint(
                workflow_run_id=workflow_run_id,
                step_index=step_index,
                state=state.value,
                idempotency_key=idempotency_key,
                context=ctx_copy,
                state_hash=state_hash,
                run_status=run_status,
            )
            return _to_checkpoint_record(row)

    async def get_run_snapshot(self, workflow_run_id: UUID) -> WorkflowRunSnapshot | None:
        """Load the latest durable snapshot for `workflow_run_id`."""
        async with AsyncUnitOfWork(self._db) as uow:
            run = await uow.workflows.get_run(workflow_run_id)
            if run is None:
                return None
            checkpoints = await uow.workflows.list_checkpoints(workflow_run_id)
            latest = checkpoints[-1] if checkpoints else None
            updated_at = run.updated_at
            if updated_at.tzinfo is None:
                updated_at = updated_at.replace(tzinfo=UTC)
            return WorkflowRunSnapshot(
                workflow_run_id=UUID(run.id),
                investigation_id=UUID(run.investigation_id),
                workflow_type=run.workflow_type,
                current_state=WorkflowState(run.current_state),
                status=run.status,
                step_index=latest.step_index if latest is not None else 0,
                context=dict(latest.context_json) if latest is not None else {},
                updated_at=updated_at,
            )

    async def list_checkpoints(self, workflow_run_id: UUID) -> list[WorkflowCheckpointRecord]:
        """List all ordered checkpoints persisted for `workflow_run_id`."""
        async with AsyncUnitOfWork(self._db) as uow:
            rows = await uow.workflows.list_checkpoints(workflow_run_id)
            return [_to_checkpoint_record(row) for row in rows]

    async def list_incomplete_runs(self) -> list[WorkflowRunSnapshot]:
        """List all runs that have not reached a terminal (`COMPLETED` / `FAILED`) state."""
        snapshots: list[WorkflowRunSnapshot] = []
        async with AsyncUnitOfWork(self._db) as uow:
            runs = await uow.workflows.list_incomplete_runs()
            for run in runs:
                checkpoints = await uow.workflows.list_checkpoints(run.id)
                latest = checkpoints[-1] if checkpoints else None
                updated_at = run.updated_at
                if updated_at.tzinfo is None:
                    updated_at = updated_at.replace(tzinfo=UTC)
                snapshots.append(
                    WorkflowRunSnapshot(
                        workflow_run_id=UUID(run.id),
                        investigation_id=UUID(run.investigation_id),
                        workflow_type=run.workflow_type,
                        current_state=WorkflowState(run.current_state),
                        status=run.status,
                        step_index=latest.step_index if latest is not None else 0,
                        context=dict(latest.context_json) if latest is not None else {},
                        updated_at=updated_at,
                    )
                )
        return snapshots

    async def verify_checkpoint_integrity(self, workflow_run_id: UUID) -> bool:
        """Recompute SHA-256 hashes across every checkpoint; raise on tampering/corruption."""
        checkpoints = await self.list_checkpoints(workflow_run_id)
        for cp in checkpoints:
            expected = compute_checkpoint_hash(
                workflow_run_id=cp.workflow_run_id,
                step_index=cp.step_index,
                state=cp.state,
                context=cp.context,
            )
            if cp.state_hash != expected:
                msg = (
                    f"Checkpoint integrity mismatch for run {workflow_run_id} "
                    f"step {cp.step_index}"
                )
                raise CheckpointIntegrityError(msg)
        return True
