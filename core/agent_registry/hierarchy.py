"""Hierarchical multi-agent communication enforcement (§3)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from core.agent_registry.registry import AgentRegistry
from core.schemas.actions import ExecutionGrant
from core.schemas.messages import (
    AgentEnvelope,
    HierarchyViolationError,
    validate_hierarchy_route,
)

EXECUTION_DISPATCHER_ROLES: frozenset[str] = frozenset(
    {"supervisor", "planning", "response_planner"}
)


class HierarchyEnforcer:
    """Validates cross-agent dispatch against §3 hierarchy and TrustEngine grants."""

    def __init__(self, registry: AgentRegistry) -> None:
        self._registry = registry

    def authorize_dispatch(
        self,
        sender_id: str,
        recipient_id: str,
        *,
        execution_grant: ExecutionGrant | None = None,
        investigation_id: UUID | None = None,
        now: datetime | None = None,
    ) -> None:
        """Validate whether `sender_id` may dispatch a task/message to `recipient_id`.

        Enforces:
        - Both agents are registered and recipient is available (healthy or degraded).
        - Specialists cannot directly invoke Execution agents or peer Specialists.
        - Execution agents cannot self-trigger or chain into other Execution agents.
        - Execution dispatch requires an authorized Control dispatcher (`supervisor` or
          `planning`/`response_planner`) AND an unexpired AgentTrust `ExecutionGrant`
          bound to `recipient_id` (and `investigation_id` when specified).
        """
        ts = now or datetime.now(UTC)
        sender_snap = self._registry.get_status(sender_id, now=ts)
        recipient_snap = self._registry.get_status(recipient_id, now=ts)

        if sender_snap is None:
            msg = f"Unregistered sender agent: {sender_id!r}"
            raise HierarchyViolationError(msg)
        if recipient_snap is None:
            msg = f"Unregistered recipient agent: {recipient_id!r}"
            raise HierarchyViolationError(msg)
        if recipient_snap.status in {"unhealthy", "offline"}:
            msg = (
                f"Recipient agent {recipient_id!r} is unavailable "
                f"(status={recipient_snap.status})"
            )
            raise HierarchyViolationError(msg)

        sender = sender_snap.descriptor
        recipient = recipient_snap.descriptor

        if sender.category == "execution" and sender.agent_id == recipient.agent_id:
            msg = f"Execution agent {sender.agent_id!r} cannot self-trigger"
            raise HierarchyViolationError(msg)

        validate_hierarchy_route(
            sender.category,
            recipient.category,
            execution_grant_id=execution_grant.grant_id if execution_grant is not None else None,
        )

        if recipient.category == "execution":
            if sender.category != "control" or sender.role not in EXECUTION_DISPATCHER_ROLES:
                msg = (
                    f"Only Supervisor/Planner control agents may dispatch execution agents "
                    f"(got {sender.agent_id!r} role={sender.role!r})"
                )
                raise HierarchyViolationError(msg)
            if execution_grant is None:
                msg = "Execution agent dispatch requires an AgentTrust ExecutionGrant"
                raise HierarchyViolationError(msg)
            if execution_grant.expires_at <= ts:
                msg = f"ExecutionGrant {execution_grant.grant_id} has expired"
                raise HierarchyViolationError(msg)
            if execution_grant.agent_id != recipient.agent_id:
                msg = (
                    f"ExecutionGrant agent_id {execution_grant.agent_id!r} does not match "
                    f"target execution agent {recipient.agent_id!r}"
                )
                raise HierarchyViolationError(msg)
            if (
                investigation_id is not None
                and execution_grant.investigation_id != investigation_id
            ):
                msg = "ExecutionGrant investigation_id does not match dispatch investigation_id"
                raise HierarchyViolationError(msg)

    def validate_envelope(
        self,
        envelope: AgentEnvelope,
        *,
        execution_grant: ExecutionGrant | None = None,
        now: datetime | None = None,
    ) -> None:
        """Validate a concrete `AgentEnvelope` against registered agent descriptors."""
        if envelope.sender_category == "governance" or envelope.recipient_category == "governance":
            # Governance plane endpoints are external to the agent registry
            return

        self.authorize_dispatch(
            envelope.sender_id,
            envelope.recipient_id,
            execution_grant=execution_grant,
            investigation_id=envelope.investigation_id,
            now=now,
        )
        if execution_grant is not None and envelope.execution_grant_id != execution_grant.grant_id:
            msg = "Envelope execution_grant_id does not match supplied ExecutionGrant"
            raise HierarchyViolationError(msg)
