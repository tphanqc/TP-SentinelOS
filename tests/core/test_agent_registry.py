"""Unit tests for AgentDescriptor, AgentRegistry, heartbeats, and HierarchyEnforcer."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from core.agent_registry import (
    AgentDescriptor,
    AgentRegistry,
    AgentRegistryError,
    HierarchyEnforcer,
    ModelPreference,
)
from core.schemas import (
    AgentEnvelope,
    ExecutionGrant,
    HierarchyViolationError,
    compute_sha256,
)


def _descriptor(
    agent_id: str,
    *,
    role: str,
    category: str,
    version: str = "1.0.0",
    capabilities: tuple[str, ...] = (),
    permitted_skills: tuple[str, ...] = (),
    max_concurrency: int = 4,
) -> AgentDescriptor:
    return AgentDescriptor(
        agent_id=agent_id,
        name=role.replace("_", " ").title(),
        role=role,
        category=category,  # type: ignore[arg-type]
        version=version,
        capabilities=capabilities,
        permitted_skills=permitted_skills,
        model_preference=ModelPreference(preferred_profile=role),
        input_schema_ref="core.schemas.messages:AgentEnvelope",
        output_schema_ref="core.schemas.findings:AgentFinding",
        max_concurrency=max_concurrency,
    )


def _make_grant(
    *,
    agent_id: str,
    investigation_id: UUID,
    now: datetime,
    ttl_seconds: int = 120,
) -> ExecutionGrant:
    return ExecutionGrant(
        nonce="f" * 64,
        action_digest=compute_sha256(f"{agent_id}:{investigation_id}"),
        investigation_id=investigation_id,
        agent_id=agent_id,
        tool_id="firewall.apply_block_rule",
        target_resource="device:fw-lab-01",
        approved_by="human:approver@sentinel.local",
        issued_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds),
        signature="ed25519-signature-token-placeholder",
        key_id="trust-key-1",
    )


@pytest.mark.unit
def test_agent_descriptor_validates_id_category_semver_and_local_invariant() -> None:
    """Verify descriptor rejects mismatched category prefixes, bad SemVer, or disabled guard."""
    with pytest.raises(ValidationError, match="category prefix"):
        _descriptor(
            "agent:specialist:network_security",
            role="network_security",
            category="execution",
        )

    with pytest.raises(ValidationError, match="SemVer"):
        _descriptor(
            "agent:specialist:network_security",
            role="network_security",
            category="specialist",
            version="v1.0",
        )

    with pytest.raises(ValidationError, match="require_local_for_restricted"):
        ModelPreference(preferred_profile="supervisor", require_local_for_restricted=False)


@pytest.mark.unit
def test_registry_version_tracking_heartbeats_and_dynamic_queries() -> None:
    """Verify registration upgrades, heartbeat TTL transitions, and capability/skill lookup."""
    t0 = datetime(2026, 12, 22, 8, 0, 0, tzinfo=UTC)
    registry = AgentRegistry(heartbeat_ttl_seconds=30.0, offline_ttl_seconds=90.0)

    net_v1 = _descriptor(
        "agent:specialist:network_security",
        role="network_security",
        category="specialist",
        version="1.0.0",
        capabilities=("network.flow.analysis", "firewall.inspect"),
        permitted_skills=("network_flow_analysis", "firewall_inspection"),
        max_concurrency=2,
    )
    ti_agent = _descriptor(
        "agent:specialist:threat_intel",
        role="threat_intel",
        category="specialist",
        capabilities=("ioc.enrichment",),
        permitted_skills=("ioc_lookup", "ip_reputation"),
    )

    snap1 = registry.register(net_v1, now=t0)
    assert snap1.status == "healthy"
    assert snap1.version_history == ("1.0.0",)

    # SemVer upgrade preserves version history
    net_v2 = net_v1.model_copy(update={"version": "1.1.0"})
    snap2 = registry.register(net_v2, now=t0 + timedelta(seconds=5))
    assert snap2.descriptor.version == "1.1.0"
    assert snap2.version_history == ("1.0.0", "1.1.0")

    registry.register(ti_agent, now=t0)

    # Dynamic queries by category, capability, and skill
    assert len(registry.find_by_category("specialist", now=t0 + timedelta(seconds=5))) == 2
    flow_agents = registry.find_by_capability(
        "network.flow.analysis",
        category="specialist",
        now=t0 + timedelta(seconds=5),
    )
    assert [a.descriptor.agent_id for a in flow_agents] == ["agent:specialist:network_security"]
    ioc_agents = registry.find_by_skill("ioc_lookup", now=t0 + timedelta(seconds=5))
    assert [a.descriptor.agent_id for a in ioc_agents] == ["agent:specialist:threat_intel"]

    # Saturation at max_concurrency transitions status to degraded
    degraded = registry.heartbeat(
        "agent:specialist:network_security",
        active_tasks=2,
        now=t0 + timedelta(seconds=10),
    )
    assert degraded.status == "degraded"
    assert (
        registry.find_by_capability(
            "network.flow.analysis",
            only_healthy=True,
            now=t0 + timedelta(seconds=10),
        )
        == []
    )

    # Missing heartbeats transition unhealthy (>30s) -> offline (>90s)
    unhealthy = registry.get_status(
        "agent:specialist:network_security",
        now=t0 + timedelta(seconds=50),
    )
    assert unhealthy is not None and unhealthy.status == "unhealthy"

    offline = registry.get_status(
        "agent:specialist:network_security",
        now=t0 + timedelta(seconds=120),
    )
    assert offline is not None and offline.status == "offline"

    # Fresh heartbeat recovers healthy status
    recovered = registry.heartbeat(
        "agent:specialist:network_security",
        active_tasks=0,
        now=t0 + timedelta(seconds=125),
    )
    assert recovered.status == "healthy"

    registry.deregister("agent:specialist:threat_intel")
    assert registry.get("agent:specialist:threat_intel") is None

    with pytest.raises(AgentRegistryError, match="unregistered"):
        registry.heartbeat("agent:specialist:threat_intel")


@pytest.mark.unit
def test_hierarchy_enforcer_blocks_unauthorized_cross_tier_and_self_execution() -> None:
    """Verify §3 hierarchy: specialists cannot invoke execution; execution requires grant."""
    now = datetime(2026, 12, 22, 8, 30, 0, tzinfo=UTC)
    inv_id = uuid4()
    registry = AgentRegistry()

    supervisor = _descriptor("agent:control:supervisor", role="supervisor", category="control")
    verifier = _descriptor("agent:control:verification", role="verification", category="control")
    network = _descriptor(
        "agent:specialist:network_security",
        role="network_security",
        category="specialist",
    )
    threat_intel = _descriptor(
        "agent:specialist:threat_intel",
        role="threat_intel",
        category="specialist",
    )
    fw_exec = _descriptor(
        "agent:execution:firewall_response",
        role="firewall_response",
        category="execution",
    )
    ep_exec = _descriptor(
        "agent:execution:endpoint_containment",
        role="endpoint_containment",
        category="execution",
    )

    for desc in (supervisor, verifier, network, threat_intel, fw_exec, ep_exec):
        registry.register(desc, now=now)

    enforcer = HierarchyEnforcer(registry)

    # Valid control <-> specialist routes
    enforcer.authorize_dispatch(supervisor.agent_id, network.agent_id, now=now)
    enforcer.authorize_dispatch(network.agent_id, supervisor.agent_id, now=now)

    # Forbidden: specialist -> execution
    with pytest.raises(HierarchyViolationError, match="Forbidden"):
        enforcer.authorize_dispatch(network.agent_id, fw_exec.agent_id, now=now)

    # Forbidden: specialist -> peer specialist
    with pytest.raises(HierarchyViolationError, match="Forbidden"):
        enforcer.authorize_dispatch(network.agent_id, threat_intel.agent_id, now=now)

    # Forbidden: execution self-trigger & execution -> execution chaining
    with pytest.raises(HierarchyViolationError, match="cannot self-trigger"):
        enforcer.authorize_dispatch(fw_exec.agent_id, fw_exec.agent_id, now=now)
    with pytest.raises(HierarchyViolationError, match="Forbidden"):
        enforcer.authorize_dispatch(fw_exec.agent_id, ep_exec.agent_id, now=now)

    # Forbidden: control -> execution WITHOUT ExecutionGrant
    with pytest.raises(HierarchyViolationError, match="execution_grant_id"):
        enforcer.authorize_dispatch(supervisor.agent_id, fw_exec.agent_id, now=now)

    # Forbidden: non-dispatcher control role (verification) -> execution even WITH grant
    grant = _make_grant(agent_id=fw_exec.agent_id, investigation_id=inv_id, now=now)
    with pytest.raises(HierarchyViolationError, match="Supervisor/Planner"):
        enforcer.authorize_dispatch(
            verifier.agent_id,
            fw_exec.agent_id,
            execution_grant=grant,
            investigation_id=inv_id,
            now=now,
        )

    # Forbidden: expired grant (agent itself is still healthy)
    expired_grant = _make_grant(
        agent_id=fw_exec.agent_id,
        investigation_id=inv_id,
        now=now - timedelta(seconds=150),
        ttl_seconds=120,
    )
    with pytest.raises(HierarchyViolationError, match="expired"):
        enforcer.authorize_dispatch(
            supervisor.agent_id,
            fw_exec.agent_id,
            execution_grant=expired_grant,
            investigation_id=inv_id,
            now=now,
        )

    # Forbidden: grant bound to different execution agent
    wrong_agent_grant = _make_grant(agent_id=ep_exec.agent_id, investigation_id=inv_id, now=now)
    with pytest.raises(HierarchyViolationError, match="does not match target"):
        enforcer.authorize_dispatch(
            supervisor.agent_id,
            fw_exec.agent_id,
            execution_grant=wrong_agent_grant,
            investigation_id=inv_id,
            now=now,
        )

    # Allowed: Supervisor -> Execution WITH valid grant & matching envelope
    enforcer.authorize_dispatch(
        supervisor.agent_id,
        fw_exec.agent_id,
        execution_grant=grant,
        investigation_id=inv_id,
        now=now,
    )
    envelope = AgentEnvelope(
        investigation_id=inv_id,
        workflow_id=uuid4(),
        trace_id="0123456789abcdef0123456789abcdef",
        sender_id=supervisor.agent_id,
        sender_category="control",
        recipient_id=fw_exec.agent_id,
        recipient_category="execution",
        payload_type="ApplyFirewallBlock",
        execution_grant_id=grant.grant_id,
    )
    enforcer.validate_envelope(envelope, execution_grant=grant, now=now)
