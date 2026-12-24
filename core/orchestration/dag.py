"""Parallel fan-out / fan-in DAG executor for concurrent specialist agent waves (§3.2)."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class DagValidationError(ValueError):
    """Raised when an investigation DAG contains cycles, duplicates, or unknown dependencies."""


class DagNode(BaseModel):
    """Declarative node in a multi-agent investigation execution DAG."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    node_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    depends_on: tuple[str, ...] = ()
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=120.0)
    payload: dict[str, Any] = Field(default_factory=dict)


class DagNodeResult(BaseModel):
    """Execution outcome for a single DAG node."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    node_id: str
    agent_id: str
    status: Literal["succeeded", "failed", "skipped"]
    output: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    duration_ms: float = Field(default=0.0, ge=0.0)


class DagExecutionResult(BaseModel):
    """Aggregated fan-out / fan-in outcome across all DAG waves."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    waves: tuple[tuple[str, ...], ...]
    results: dict[str, DagNodeResult]
    all_succeeded: bool


DagNodeRunner = Callable[[DagNode, dict[str, DagNodeResult]], Awaitable[dict[str, Any]]]
DagCheckpointCallback = Callable[[DagNodeResult], Awaitable[None]]


def compute_waves(nodes: tuple[DagNode, ...] | list[DagNode]) -> tuple[tuple[str, ...], ...]:
    """Validate acyclicity and group DAG nodes into parallel execution waves (Kahn's algorithm)."""
    if not nodes:
        return ()

    node_map: dict[str, DagNode] = {}
    for node in nodes:
        if node.node_id in node_map:
            msg = f"Duplicate DAG node_id: {node.node_id!r}"
            raise DagValidationError(msg)
        node_map[node.node_id] = node

    in_degree: dict[str, int] = {nid: 0 for nid in node_map}
    dependents: dict[str, list[str]] = {nid: [] for nid in node_map}

    for node in nodes:
        for dep in node.depends_on:
            if dep not in node_map:
                msg = f"DAG node {node.node_id!r} depends on unknown node {dep!r}"
                raise DagValidationError(msg)
            in_degree[node.node_id] += 1
            dependents[dep].append(node.node_id)

    ready = deque(sorted(nid for nid, deg in in_degree.items() if deg == 0))
    waves: list[tuple[str, ...]] = []
    visited = 0

    while ready:
        current_wave = tuple(sorted(ready))
        ready.clear()
        waves.append(current_wave)
        next_ready: list[str] = []

        for nid in current_wave:
            visited += 1
            for child in dependents[nid]:
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    next_ready.append(child)

        for child in sorted(next_ready):
            ready.append(child)

    if visited != len(node_map):
        msg = "DAG contains a dependency cycle"
        raise DagValidationError(msg)

    return tuple(waves)


class ParallelDagExecutor:
    """Executes DAG waves concurrently with fan-in dependency wiring and resume support."""

    async def execute(
        self,
        nodes: tuple[DagNode, ...] | list[DagNode],
        runner: DagNodeRunner,
        *,
        completed_results: dict[str, DagNodeResult] | None = None,
        on_node_complete: DagCheckpointCallback | None = None,
    ) -> DagExecutionResult:
        """Run all DAG waves; skip already-checkpointed nodes on crash recovery."""
        waves = compute_waves(nodes)
        node_map = {n.node_id: n for n in nodes}
        results: dict[str, DagNodeResult] = dict(completed_results or {})

        for wave in waves:
            coros = [
                self._run_single_node(
                    node=node_map[nid],
                    runner=runner,
                    prior_results=dict(results),
                    existing=results.get(nid),
                    on_node_complete=on_node_complete,
                )
                for nid in wave
            ]
            wave_outcomes = await asyncio.gather(*coros)
            for outcome in wave_outcomes:
                results[outcome.node_id] = outcome

        all_ok = all(res.status == "succeeded" for res in results.values())
        return DagExecutionResult(waves=waves, results=results, all_succeeded=all_ok)

    async def _run_single_node(
        self,
        *,
        node: DagNode,
        runner: DagNodeRunner,
        prior_results: dict[str, DagNodeResult],
        existing: DagNodeResult | None,
        on_node_complete: DagCheckpointCallback | None,
    ) -> DagNodeResult:
        if existing is not None and existing.status == "succeeded":
            return existing

        failed_deps = [
            dep for dep in node.depends_on if prior_results[dep].status != "succeeded"
        ]
        if failed_deps:
            skipped = DagNodeResult(
                node_id=node.node_id,
                agent_id=node.agent_id,
                status="skipped",
                error=f"Upstream dependencies failed: {', '.join(failed_deps)}",
            )
            if on_node_complete is not None:
                await on_node_complete(skipped)
            return skipped

        start = time.perf_counter()
        try:
            output = await asyncio.wait_for(
                runner(node, prior_results),
                timeout=node.timeout_seconds,
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            result = DagNodeResult(
                node_id=node.node_id,
                agent_id=node.agent_id,
                status="succeeded",
                output=dict(output),
                duration_ms=elapsed_ms,
            )
        except TimeoutError:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            result = DagNodeResult(
                node_id=node.node_id,
                agent_id=node.agent_id,
                status="failed",
                error=f"Node {node.node_id!r} timed out after {node.timeout_seconds}s",
                duration_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            result = DagNodeResult(
                node_id=node.node_id,
                agent_id=node.agent_id,
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
                duration_ms=elapsed_ms,
            )

        if on_node_complete is not None:
            await on_node_complete(result)
        return result
