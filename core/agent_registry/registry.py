"""In-memory Agent Registry supporting versioning, heartbeats, and capability discovery."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from core.agent_registry.models import (
    AgentDescriptor,
    AgentHealthStatus,
    AgentStatusSnapshot,
    RegisteredAgentCategory,
)


@dataclass
class _RegisteredAgentState:
    descriptor: AgentDescriptor
    registered_at: datetime
    last_heartbeat_at: datetime
    active_tasks: int = 0
    degraded: bool = False
    version_history: list[str] = field(default_factory=list)


class AgentRegistryError(ValueError):
    """Raised when an invalid agent registration or lookup operation is attempted."""


class AgentRegistry:
    """Central registry for discovering, versioning, and monitoring TP-SentinelOS agents."""

    def __init__(
        self,
        *,
        heartbeat_ttl_seconds: float = 60.0,
        offline_ttl_seconds: float = 180.0,
    ) -> None:
        if heartbeat_ttl_seconds <= 0 or offline_ttl_seconds <= heartbeat_ttl_seconds:
            msg = "Requires 0 < heartbeat_ttl_seconds < offline_ttl_seconds"
            raise ValueError(msg)
        self._heartbeat_ttl_seconds = heartbeat_ttl_seconds
        self._offline_ttl_seconds = offline_ttl_seconds
        self._agents: dict[str, _RegisteredAgentState] = {}

    def _compute_health(
        self,
        state: _RegisteredAgentState,
        now: datetime,
    ) -> AgentHealthStatus:
        elapsed = (now - state.last_heartbeat_at).total_seconds()
        if elapsed > self._offline_ttl_seconds:
            return "offline"
        if elapsed > self._heartbeat_ttl_seconds:
            return "unhealthy"
        if state.degraded or state.active_tasks >= state.descriptor.max_concurrency:
            return "degraded"
        return "healthy"

    def _to_snapshot(
        self,
        state: _RegisteredAgentState,
        now: datetime,
    ) -> AgentStatusSnapshot:
        return AgentStatusSnapshot(
            descriptor=state.descriptor,
            status=self._compute_health(state, now),
            registered_at=state.registered_at,
            last_heartbeat_at=state.last_heartbeat_at,
            active_tasks=state.active_tasks,
            version_history=tuple(state.version_history),
        )

    def register(
        self,
        descriptor: AgentDescriptor,
        *,
        now: datetime | None = None,
    ) -> AgentStatusSnapshot:
        """Register a new agent or upgrade the version of an existing agent."""
        ts = now or datetime.now(UTC)
        existing = self._agents.get(descriptor.agent_id)
        if existing is not None:
            if existing.descriptor.category != descriptor.category:
                msg = (
                    f"Cannot change category of registered agent {descriptor.agent_id!r} "
                    f"from {existing.descriptor.category!r} to {descriptor.category!r}"
                )
                raise AgentRegistryError(msg)
            history = list(existing.version_history)
            if not history or history[-1] != descriptor.version:
                history.append(descriptor.version)
            existing.descriptor = descriptor
            existing.last_heartbeat_at = ts
            existing.version_history = history
            return self._to_snapshot(existing, ts)

        state = _RegisteredAgentState(
            descriptor=descriptor,
            registered_at=ts,
            last_heartbeat_at=ts,
            version_history=[descriptor.version],
        )
        self._agents[descriptor.agent_id] = state
        return self._to_snapshot(state, ts)

    def deregister(self, agent_id: str) -> None:
        """Remove an agent from the registry."""
        if agent_id not in self._agents:
            msg = f"Agent not registered: {agent_id!r}"
            raise AgentRegistryError(msg)
        del self._agents[agent_id]

    def get(self, agent_id: str) -> AgentDescriptor | None:
        """Return the active `AgentDescriptor` for `agent_id`, or None."""
        state = self._agents.get(agent_id)
        return state.descriptor if state is not None else None

    def get_status(
        self,
        agent_id: str,
        *,
        now: datetime | None = None,
    ) -> AgentStatusSnapshot | None:
        """Return current health and version snapshot for `agent_id`, or None."""
        state = self._agents.get(agent_id)
        if state is None:
            return None
        return self._to_snapshot(state, now or datetime.now(UTC))

    def heartbeat(
        self,
        agent_id: str,
        *,
        active_tasks: int = 0,
        degraded: bool = False,
        now: datetime | None = None,
    ) -> AgentStatusSnapshot:
        """Update heartbeat timestamp, active task load, and health flag for an agent."""
        state = self._agents.get(agent_id)
        if state is None:
            msg = f"Cannot record heartbeat for unregistered agent: {agent_id!r}"
            raise AgentRegistryError(msg)
        if active_tasks < 0:
            msg = "active_tasks cannot be negative"
            raise ValueError(msg)
        ts = now or datetime.now(UTC)
        state.last_heartbeat_at = ts
        state.active_tasks = active_tasks
        state.degraded = degraded
        return self._to_snapshot(state, ts)

    def list_all(
        self,
        *,
        only_healthy: bool = False,
        now: datetime | None = None,
    ) -> list[AgentStatusSnapshot]:
        """List all registered agents, optionally filtered to healthy/degraded available ones."""
        ts = now or datetime.now(UTC)
        snapshots = [
            self._to_snapshot(state, ts)
            for _id, state in sorted(self._agents.items(), key=lambda item: item[0])
        ]
        if only_healthy:
            return [snap for snap in snapshots if snap.status == "healthy"]
        return snapshots

    def find_by_category(
        self,
        category: RegisteredAgentCategory,
        *,
        only_healthy: bool = False,
        now: datetime | None = None,
    ) -> list[AgentStatusSnapshot]:
        """Return registered agents belonging to `category`."""
        return [
            snap
            for snap in self.list_all(only_healthy=only_healthy, now=now)
            if snap.descriptor.category == category
        ]

    def find_by_capability(
        self,
        capability: str,
        *,
        category: RegisteredAgentCategory | None = None,
        only_healthy: bool = True,
        now: datetime | None = None,
    ) -> list[AgentStatusSnapshot]:
        """Discover agents advertising `capability`, optionally narrowed by category."""
        results: list[AgentStatusSnapshot] = []
        for snap in self.list_all(only_healthy=only_healthy, now=now):
            if category is not None and snap.descriptor.category != category:
                continue
            if capability in snap.descriptor.capabilities:
                results.append(snap)
        return results

    def find_by_skill(
        self,
        skill_name: str,
        *,
        only_healthy: bool = True,
        now: datetime | None = None,
    ) -> list[AgentStatusSnapshot]:
        """Discover registered agents permitted to invoke `skill_name`."""
        return [
            snap
            for snap in self.list_all(only_healthy=only_healthy, now=now)
            if skill_name in snap.descriptor.permitted_skills
        ]
