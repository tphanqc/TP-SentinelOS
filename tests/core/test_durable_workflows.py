"""Unit tests for durable investigation workflows, crash recovery, and parallel DAGs."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID, uuid4

import pytest

from core.event_bus import InMemoryEventBus
from core.orchestration import (
    CheckpointStore,
    DagNode,
    DagNodeResult,
    DagValidationError,
    DurableWorkflowEngine,
    InvalidTransitionError,
    ParallelDagExecutor,
    StepOutcome,
    WorkflowRunSnapshot,
    WorkflowState,
    compute_waves,
    validate_transition,
)
from core.storage import AsyncUnitOfWork, DatabaseManager, build_database_manager


@pytest.fixture
async def durable_db() -> AsyncIterator[DatabaseManager]:
    """Provide an isolated async SQLite database with all core tables."""
    db = build_database_manager("sqlite+aiosqlite:///:memory:")
    await db.create_all()
    try:
        yield db
    finally:
        await db.dispose()


async def _seed_investigation(db: DatabaseManager, title: str = "C2 Investigation") -> UUID:
    inv_id = uuid4()
    async with AsyncUnitOfWork(db) as uow:
        await uow.investigations.create(investigation_id=inv_id, title=title, severity="high")
    return inv_id


def _register_full_pipeline_handlers(
    engine: DurableWorkflowEngine,
    call_counts: dict[str, int],
) -> None:
    def _track(name: str) -> None:
        call_counts[name] = call_counts.get(name, 0) + 1

    async def on_created(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("CREATED")
        return StepOutcome(WorkflowState.PLANNING)

    async def on_planning(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("PLANNING")
        return StepOutcome(WorkflowState.INVESTIGATING, {"plan": ["network", "ti", "endpoint"]})

    async def on_investigating(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("INVESTIGATING")
        return StepOutcome(WorkflowState.CORRELATING, {"findings_count": 3})

    async def on_correlating(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("CORRELATING")
        return StepOutcome(WorkflowState.RISK_ASSESSING, {"attack_path_len": 4})

    async def on_risk(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("RISK_ASSESSING")
        return StepOutcome(WorkflowState.PLANNING_RESPONSE, {"risk_score": 72.0})

    async def on_plan_resp(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("PLANNING_RESPONSE")
        return StepOutcome(WorkflowState.AWAITING_TRUST, {"proposed_tool": "firewall.block"})

    async def on_trust(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("AWAITING_TRUST")
        return StepOutcome(WorkflowState.AWAITING_APPROVAL, {"approval_required": True})

    async def on_executing(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("EXECUTING")
        return StepOutcome(
            WorkflowState.VERIFYING,
            {"firewall_rule_id": "rule-42"},
            execution_receipt_id="rcpt-001",
        )

    async def on_verifying(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("VERIFYING")
        return StepOutcome(WorkflowState.COMPLETED, {"verified": True})

    async def on_rolled_back(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("ROLLED_BACK")
        return StepOutcome(WorkflowState.COMPLETED, {"rollback_completed": True})

    async def on_blocked(_snap: WorkflowRunSnapshot) -> StepOutcome:
        _track("BLOCKED")
        return StepOutcome(WorkflowState.COMPLETED, {"blocked_recorded": True})

    engine.register_handler(WorkflowState.CREATED, on_created)
    engine.register_handler(WorkflowState.PLANNING, on_planning)
    engine.register_handler(WorkflowState.INVESTIGATING, on_investigating)
    engine.register_handler(WorkflowState.CORRELATING, on_correlating)
    engine.register_handler(WorkflowState.RISK_ASSESSING, on_risk)
    engine.register_handler(WorkflowState.PLANNING_RESPONSE, on_plan_resp)
    engine.register_handler(WorkflowState.AWAITING_TRUST, on_trust)
    engine.register_handler(WorkflowState.EXECUTING, on_executing)
    engine.register_handler(WorkflowState.VERIFYING, on_verifying)
    engine.register_handler(WorkflowState.ROLLED_BACK, on_rolled_back)
    engine.register_handler(WorkflowState.BLOCKED, on_blocked)


@pytest.mark.unit
async def test_full_lifecycle_approval_pause_resume_and_checkpoint_integrity(
    durable_db: DatabaseManager,
) -> None:
    """Verify full CREATED -> AWAITING_APPROVAL -> EXECUTING -> VERIFYING -> COMPLETED flow."""
    inv_id = await _seed_investigation(durable_db)
    bus = InMemoryEventBus()
    await bus.connect()
    store = CheckpointStore(durable_db)
    engine = DurableWorkflowEngine(store, event_bus=bus)
    counts: dict[str, int] = {}
    _register_full_pipeline_handlers(engine, counts)

    run = await engine.start_workflow(investigation_id=inv_id, initial_context={"alert": "c2"})
    paused = await engine.run_until_wait_or_done(run.workflow_run_id)
    assert paused.current_state == WorkflowState.AWAITING_APPROVAL
    assert paused.status == "PAUSED"
    assert counts.get("EXECUTING", 0) == 0

    # Human approves with AgentTrust ExecutionGrant
    approved = await engine.deliver_approval_decision(
        run.workflow_run_id,
        approved=True,
        decided_by="human:soc_lead",
        grant_id=uuid4(),
        rationale="Confirmed APT C2 beacon",
    )
    assert approved.current_state == WorkflowState.EXECUTING

    finished = await engine.run_until_wait_or_done(run.workflow_run_id)
    assert finished.current_state == WorkflowState.COMPLETED
    assert finished.status == "COMPLETED"
    assert finished.context["verified"] is True
    assert finished.context["execution_receipt_id"] == "rcpt-001"
    assert counts["EXECUTING"] == 1

    assert await store.verify_checkpoint_integrity(run.workflow_run_id) is True
    assert len(bus.published_messages) >= 10
    await bus.close()


@pytest.mark.unit
async def test_invalid_transition_and_human_denial_blocks_execution(
    durable_db: DatabaseManager,
) -> None:
    """Verify illegal state skips fail and human denial moves to BLOCKED -> COMPLETED."""
    with pytest.raises(InvalidTransitionError, match="CREATED -> EXECUTING"):
        validate_transition(WorkflowState.CREATED, WorkflowState.EXECUTING)

    inv_id = await _seed_investigation(durable_db, "Denied Action Investigation")
    store = CheckpointStore(durable_db)
    engine = DurableWorkflowEngine(store)
    counts: dict[str, int] = {}
    _register_full_pipeline_handlers(engine, counts)

    run = await engine.start_workflow(investigation_id=inv_id)
    paused = await engine.run_until_wait_or_done(run.workflow_run_id)
    assert paused.current_state == WorkflowState.AWAITING_APPROVAL

    denied = await engine.deliver_approval_decision(
        run.workflow_run_id,
        approved=False,
        decided_by="human:soc_lead",
        rationale="False positive scheduled backup",
    )
    assert denied.current_state == WorkflowState.BLOCKED

    completed = await engine.run_until_wait_or_done(run.workflow_run_id)
    assert completed.current_state == WorkflowState.COMPLETED
    assert completed.context["blocked_recorded"] is True
    assert counts.get("EXECUTING", 0) == 0


@pytest.mark.unit
async def test_resume_incomplete_workflows_survives_restart_without_duplicate_side_effects(
    durable_db: DatabaseManager,
) -> None:
    """Verify startup recovery resumes interrupted runs and never double-executes EXECUTING."""
    inv_mid = await _seed_investigation(durable_db, "Interrupted mid-correlation")
    inv_paused = await _seed_investigation(durable_db, "Parked for approval")
    inv_crash_exec = await _seed_investigation(durable_db, "Crashed mid-executing")

    store = CheckpointStore(durable_db)
    engine_before_crash = DurableWorkflowEngine(store)
    counts_before: dict[str, int] = {}
    _register_full_pipeline_handlers(engine_before_crash, counts_before)

    # 1. Advance inv_mid to CORRELATING and stop (simulating worker crash)
    run_mid = await engine_before_crash.start_workflow(investigation_id=inv_mid)
    for _ in range(3):
        await engine_before_crash.step_once(run_mid.workflow_run_id)
    mid_snap = await store.get_run_snapshot(run_mid.workflow_run_id)
    assert mid_snap is not None and mid_snap.current_state == WorkflowState.CORRELATING

    # 2. Park inv_paused at AWAITING_APPROVAL
    run_paused = await engine_before_crash.start_workflow(investigation_id=inv_paused)
    await engine_before_crash.run_until_wait_or_done(run_paused.workflow_run_id)

    # 3. Simulate inv_crash_exec crashing right after pre-dispatch write-ahead checkpoint
    run_exec = await engine_before_crash.start_workflow(investigation_id=inv_crash_exec)
    await store.save_checkpoint(
        workflow_run_id=run_exec.workflow_run_id,
        step_index=1,
        state=WorkflowState.EXECUTING,
        idempotency_key=f"{run_exec.workflow_run_id}:step:1:EXECUTING:pre_dispatch",
        context={"_execution_dispatched": True},
    )

    # Process restarts with a brand-new DurableWorkflowEngine instance
    engine_after_restart = DurableWorkflowEngine(store)
    counts_after: dict[str, int] = {}
    _register_full_pipeline_handlers(engine_after_restart, counts_after)

    resumed = await engine_after_restart.resume_incomplete_workflows()
    by_id = {snap.workflow_run_id: snap for snap in resumed}

    # inv_mid resumed from CORRELATING -> AWAITING_APPROVAL without re-running earlier steps
    assert by_id[run_mid.workflow_run_id].current_state == WorkflowState.AWAITING_APPROVAL
    assert counts_after.get("PLANNING", 0) == 0
    assert counts_after.get("INVESTIGATING", 0) == 0
    assert counts_after.get("CORRELATING", 0) == 1

    # inv_paused stayed safely parked at AWAITING_APPROVAL
    assert by_id[run_paused.workflow_run_id].current_state == WorkflowState.AWAITING_APPROVAL

    # inv_crash_exec transitioned safely to ROLLED_BACK -> COMPLETED with ZERO re-execution!
    assert by_id[run_exec.workflow_run_id].current_state == WorkflowState.COMPLETED
    assert by_id[run_exec.workflow_run_id].context["recovered_from_mid_execution_crash"] is True
    assert counts_after.get("EXECUTING", 0) == 0
    assert counts_after.get("ROLLED_BACK", 0) == 1


@pytest.mark.unit
async def test_parallel_dag_fan_out_fan_in_resume_and_validation() -> None:
    """Verify parallel specialist waves run concurrently, fan in, resume, and reject cycles."""
    nodes = (
        DagNode(node_id="network", agent_id="agent:specialist:network_security"),
        DagNode(node_id="threat_intel", agent_id="agent:specialist:threat_intel"),
        DagNode(node_id="endpoint", agent_id="agent:specialist:endpoint_security"),
        DagNode(
            node_id="correlate",
            agent_id="agent:specialist:incident_investigator",
            depends_on=("network", "threat_intel", "endpoint"),
        ),
    )

    waves = compute_waves(nodes)
    assert waves == (("endpoint", "network", "threat_intel"), ("correlate",))

    active_concurrent = 0
    max_concurrent = 0
    executed_order: list[str] = []

    async def runner(node: DagNode, prior: dict[str, DagNodeResult]) -> dict[str, Any]:
        nonlocal active_concurrent, max_concurrent
        active_concurrent += 1
        max_concurrent = max(max_concurrent, active_concurrent)
        try:
            await asyncio.sleep(0.02)
            executed_order.append(node.node_id)
            if node.node_id == "correlate":
                return {"correlated_from": sorted(prior.keys())}
            return {"agent": node.agent_id, "ok": True}
        finally:
            active_concurrent -= 1

    executor = ParallelDagExecutor()
    dag_result = await executor.execute(nodes, runner)

    assert dag_result.all_succeeded is True
    assert max_concurrent == 3
    assert dag_result.results["correlate"].output["correlated_from"] == [
        "endpoint",
        "network",
        "threat_intel",
    ]

    # Resume skips already-completed specialist nodes and only executes remaining nodes
    executed_order.clear()
    partial_completed = {
        "network": dag_result.results["network"],
        "threat_intel": dag_result.results["threat_intel"],
    }
    resumed_result = await executor.execute(nodes, runner, completed_results=partial_completed)
    assert resumed_result.all_succeeded is True
    assert executed_order == ["endpoint", "correlate"]

    # Upstream failure skips dependent fan-in node
    async def failing_runner(node: DagNode, _prior: dict[str, DagNodeResult]) -> dict[str, Any]:
        if node.node_id == "endpoint":
            raise RuntimeError("wazuh timeout")
        return {"ok": True}

    failed_dag = await executor.execute(nodes, failing_runner)
    assert failed_dag.all_succeeded is False
    assert failed_dag.results["endpoint"].status == "failed"
    assert failed_dag.results["correlate"].status == "skipped"

    # Cycle detection & unknown dependency rejected
    cyclic = (
        DagNode(node_id="a", agent_id="agent:specialist:network_security", depends_on=("b",)),
        DagNode(node_id="b", agent_id="agent:specialist:threat_intel", depends_on=("a",)),
    )
    with pytest.raises(DagValidationError, match="cycle"):
        compute_waves(cyclic)
