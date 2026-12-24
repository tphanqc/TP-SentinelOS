"""Crash-resilient durable investigation workflow state machine (§3.2, Spec 02)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from core.event_bus.interface import EventBus
from core.event_bus.subjects import Subjects
from core.orchestration.checkpoint import (
    NON_IDEMPOTENT_STATES,
    PAUSED_STATES,
    TERMINAL_STATES,
    CheckpointStore,
    WorkflowRunSnapshot,
    WorkflowState,
)


class InvalidTransitionError(ValueError):
    """Raised when a workflow attempts a transition prohibited by the state graph."""


ALLOWED_TRANSITIONS: dict[WorkflowState, frozenset[WorkflowState]] = {
    WorkflowState.CREATED: frozenset({WorkflowState.PLANNING, WorkflowState.FAILED}),
    WorkflowState.PLANNING: frozenset({WorkflowState.INVESTIGATING, WorkflowState.FAILED}),
    WorkflowState.INVESTIGATING: frozenset({WorkflowState.CORRELATING, WorkflowState.FAILED}),
    WorkflowState.CORRELATING: frozenset({WorkflowState.RISK_ASSESSING, WorkflowState.FAILED}),
    WorkflowState.RISK_ASSESSING: frozenset(
        {WorkflowState.PLANNING_RESPONSE, WorkflowState.COMPLETED, WorkflowState.FAILED}
    ),
    WorkflowState.PLANNING_RESPONSE: frozenset(
        {WorkflowState.AWAITING_TRUST, WorkflowState.COMPLETED, WorkflowState.FAILED}
    ),
    WorkflowState.AWAITING_TRUST: frozenset(
        {
            WorkflowState.AWAITING_APPROVAL,
            WorkflowState.EXECUTING,
            WorkflowState.BLOCKED,
            WorkflowState.FAILED,
        }
    ),
    WorkflowState.AWAITING_APPROVAL: frozenset(
        {WorkflowState.EXECUTING, WorkflowState.BLOCKED, WorkflowState.FAILED}
    ),
    WorkflowState.EXECUTING: frozenset(
        {WorkflowState.VERIFYING, WorkflowState.ROLLED_BACK, WorkflowState.FAILED}
    ),
    WorkflowState.VERIFYING: frozenset(
        {WorkflowState.COMPLETED, WorkflowState.ROLLED_BACK, WorkflowState.FAILED}
    ),
    WorkflowState.ROLLED_BACK: frozenset({WorkflowState.COMPLETED, WorkflowState.FAILED}),
    WorkflowState.BLOCKED: frozenset({WorkflowState.COMPLETED, WorkflowState.FAILED}),
    WorkflowState.COMPLETED: frozenset(),
    WorkflowState.FAILED: frozenset(),
}


@dataclass(frozen=True)
class StepOutcome:
    """Result returned by a state handler specifying the next workflow transition."""

    next_state: WorkflowState
    context_updates: dict[str, Any] = field(default_factory=dict)
    execution_receipt_id: str | None = None


StateHandler = Callable[[WorkflowRunSnapshot], Awaitable[StepOutcome]]


def validate_transition(current: WorkflowState, target: WorkflowState) -> None:
    """Assert `current -> target` is a legal state machine transition."""
    allowed = ALLOWED_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        msg = f"Invalid workflow transition: {current.value} -> {target.value}"
        raise InvalidTransitionError(msg)


class DurableWorkflowEngine:
    """Executes and recovers durable investigation workflows with atomic checkpoints.

    Guarantees:
    - Write-ahead checkpoint persistence before side-effecting `EXECUTING` actions
      and after every state transition.
    - `resume_incomplete_workflows()` recovers interrupted runs on startup without
      re-executing non-idempotent side effects or disturbing parked `AWAITING_APPROVAL` runs.
    """

    def __init__(
        self,
        checkpoint_store: CheckpointStore,
        *,
        event_bus: EventBus | None = None,
    ) -> None:
        self._store = checkpoint_store
        self._event_bus = event_bus
        self._handlers: dict[WorkflowState, StateHandler] = {}

    @property
    def checkpoint_store(self) -> CheckpointStore:
        return self._store

    def register_handler(self, state: WorkflowState, handler: StateHandler) -> None:
        """Bind an async step handler to execute whenever a run is in `state`."""
        self._handlers[state] = handler

    async def start_workflow(
        self,
        *,
        investigation_id: UUID,
        initial_context: dict[str, Any] | None = None,
        workflow_type: str = "investigation",
        run_id: UUID | None = None,
    ) -> WorkflowRunSnapshot:
        """Create a durable workflow run in `CREATED` and publish its creation event."""
        snapshot = await self._store.create_run(
            investigation_id=investigation_id,
            workflow_type=workflow_type,
            initial_context=initial_context,
            run_id=run_id,
        )
        if self._event_bus is not None:
            await self._event_bus.publish(
                Subjects.INVESTIGATIONS_CREATED,
                {
                    "investigation_id": str(snapshot.investigation_id),
                    "workflow_run_id": str(snapshot.workflow_run_id),
                    "state": snapshot.current_state.value,
                },
                message_id=f"wf-created:{snapshot.workflow_run_id}",
            )
        return snapshot

    async def step_once(self, workflow_run_id: UUID) -> WorkflowRunSnapshot:
        """Execute one durable transition step with write-ahead crash protection."""
        snapshot = await self._store.get_run_snapshot(workflow_run_id)
        if snapshot is None:
            msg = f"Workflow run not found: {workflow_run_id}"
            raise LookupError(msg)

        if snapshot.current_state in TERMINAL_STATES or snapshot.current_state in PAUSED_STATES:
            return snapshot

        current_state = snapshot.current_state
        next_step_index = snapshot.step_index + 1

        # Crash-recovery safety guard for non-idempotent EXECUTING state:
        # If a prior process already wrote the pre-execution dispatch marker, NEVER
        # re-execute the side-effecting handler; transition safely to VERIFYING (if
        # receipt exists) or ROLLED_BACK (if outcome is indeterminate).
        if current_state in NON_IDEMPOTENT_STATES and snapshot.context.get(
            "_execution_dispatched"
        ):
            recovered_target = (
                WorkflowState.VERIFYING
                if snapshot.context.get("execution_receipt_id")
                else WorkflowState.ROLLED_BACK
            )
            recovered_ctx = dict(snapshot.context)
            recovered_ctx["recovered_from_mid_execution_crash"] = True
            return await self._commit_transition(
                snapshot=snapshot,
                step_index=next_step_index,
                target_state=recovered_target,
                context=recovered_ctx,
            )

        handler = self._handlers.get(current_state)
        if handler is None:
            msg = f"No handler registered for workflow state {current_state.value!r}"
            raise RuntimeError(msg)

        working_context = dict(snapshot.context)

        # Write-ahead intent checkpoint BEFORE running non-idempotent EXECUTING side effects
        if current_state in NON_IDEMPOTENT_STATES:
            working_context["_execution_dispatched"] = True
            await self._store.save_checkpoint(
                workflow_run_id=workflow_run_id,
                step_index=next_step_index,
                state=WorkflowState.EXECUTING,
                idempotency_key=(
                    f"{workflow_run_id}:step:{next_step_index}:EXECUTING:pre_dispatch"
                ),
                context=working_context,
            )
            next_step_index += 1
            snapshot = snapshot.model_copy(
                update={"step_index": next_step_index - 1, "context": dict(working_context)}
            )

        try:
            outcome = await handler(snapshot)
        except Exception as exc:
            working_context["last_error"] = f"{type(exc).__name__}: {exc}"
            target_on_err = (
                WorkflowState.ROLLED_BACK
                if current_state in NON_IDEMPOTENT_STATES
                else WorkflowState.FAILED
            )
            return await self._commit_transition(
                snapshot=snapshot,
                step_index=next_step_index,
                target_state=target_on_err,
                context=working_context,
            )

        validate_transition(current_state, outcome.next_state)
        working_context.update(outcome.context_updates)
        if outcome.execution_receipt_id is not None:
            working_context["execution_receipt_id"] = outcome.execution_receipt_id

        return await self._commit_transition(
            snapshot=snapshot,
            step_index=next_step_index,
            target_state=outcome.next_state,
            context=working_context,
        )

    async def _commit_transition(
        self,
        *,
        snapshot: WorkflowRunSnapshot,
        step_index: int,
        target_state: WorkflowState,
        context: dict[str, Any],
    ) -> WorkflowRunSnapshot:
        await self._store.save_checkpoint(
            workflow_run_id=snapshot.workflow_run_id,
            step_index=step_index,
            state=target_state,
            idempotency_key=f"{snapshot.workflow_run_id}:step:{step_index}:{target_state.value}",
            context=context,
        )
        updated = await self._store.get_run_snapshot(snapshot.workflow_run_id)
        assert updated is not None

        if self._event_bus is not None:
            subject = (
                Subjects.INVESTIGATIONS_COMPLETED
                if target_state in TERMINAL_STATES
                else Subjects.INVESTIGATIONS_STATE_CHANGED
            )
            await self._event_bus.publish(
                subject,
                {
                    "investigation_id": str(updated.investigation_id),
                    "workflow_run_id": str(updated.workflow_run_id),
                    "from_state": snapshot.current_state.value,
                    "to_state": target_state.value,
                    "step_index": updated.step_index,
                },
                message_id=f"wf-step:{updated.workflow_run_id}:{updated.step_index}",
            )
        return updated

    async def run_until_wait_or_done(
        self,
        workflow_run_id: UUID,
        *,
        max_steps: int = 32,
    ) -> WorkflowRunSnapshot:
        """Advance a workflow until it reaches a terminal state or pauses for approval."""
        snapshot = await self._store.get_run_snapshot(workflow_run_id)
        if snapshot is None:
            msg = f"Workflow run not found: {workflow_run_id}"
            raise LookupError(msg)

        steps_executed = 0
        while (
            snapshot.current_state not in TERMINAL_STATES
            and snapshot.current_state not in PAUSED_STATES
        ):
            if steps_executed >= max_steps:
                msg = f"Workflow {workflow_run_id} exceeded max_steps={max_steps}"
                raise RuntimeError(msg)
            snapshot = await self.step_once(workflow_run_id)
            steps_executed += 1

        return snapshot

    async def deliver_approval_decision(
        self,
        workflow_run_id: UUID,
        *,
        approved: bool,
        decided_by: str,
        grant_id: UUID | None = None,
        rationale: str = "",
    ) -> WorkflowRunSnapshot:
        """Transition a parked `AWAITING_APPROVAL` run to `EXECUTING` or `BLOCKED`."""
        snapshot = await self._store.get_run_snapshot(workflow_run_id)
        if snapshot is None:
            msg = f"Workflow run not found: {workflow_run_id}"
            raise LookupError(msg)
        if snapshot.current_state != WorkflowState.AWAITING_APPROVAL:
            msg = (
                f"Cannot deliver approval decision while run is in "
                f"{snapshot.current_state.value!r}"
            )
            raise InvalidTransitionError(msg)

        if approved and grant_id is None:
            msg = "Approved decision must include an AgentTrust ExecutionGrant ID"
            raise ValueError(msg)

        target_state = WorkflowState.EXECUTING if approved else WorkflowState.BLOCKED
        updated_ctx = dict(snapshot.context)
        updated_ctx["approval_decision"] = {
            "approved": approved,
            "decided_by": decided_by,
            "grant_id": str(grant_id) if grant_id is not None else None,
            "rationale": rationale,
        }
        return await self._commit_transition(
            snapshot=snapshot,
            step_index=snapshot.step_index + 1,
            target_state=target_state,
            context=updated_ctx,
        )

    async def resume_incomplete_workflows(
        self,
        *,
        max_steps: int = 32,
    ) -> list[WorkflowRunSnapshot]:
        """Recover all incomplete workflows after a process restart.

        - Parked `AWAITING_APPROVAL` runs remain safely paused.
        - Interrupted `RUNNING` runs resume cleanly from their last checkpoint without
          re-executing non-idempotent side effects.
        """
        incomplete = await self._store.list_incomplete_runs()
        resumed: list[WorkflowRunSnapshot] = []
        for snap in incomplete:
            if snap.current_state in PAUSED_STATES:
                resumed.append(snap)
                continue
            final_snap = await self.run_until_wait_or_done(
                snap.workflow_run_id,
                max_steps=max_steps,
            )
            resumed.append(final_snap)
        return resumed
