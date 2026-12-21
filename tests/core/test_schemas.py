"""Unit tests for canonical TP-SentinelOS domain schemas and governance contracts."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from core.schemas import (
    AgentEnvelope,
    AgentFinding,
    AssetRef,
    AuthorizedAction,
    BlastRadiusMetadata,
    EvidenceRecord,
    EvidenceRef,
    ExecutionGrant,
    HierarchyViolationError,
    IndicatorOfCompromise,
    ObservedFact,
    ProposedAction,
    SecurityEvent,
    compute_sha256,
)


def _sample_proposed_action(
    *,
    investigation_id: UUID | None = None,
    parameters: dict[str, object] | None = None,
    mode: str = "privileged_write",
    rollback_hint: str = "Restore firewall snapshot pre-block revision",
) -> ProposedAction:
    return ProposedAction(
        investigation_id=investigation_id or uuid4(),
        proposed_by="agent:control:response_planner",
        tool_id="firewall.apply_block_rule",
        mode=mode,  # type: ignore[arg-type]
        target_resource="device:fw-lab-01",
        environment="lab",
        parameters=parameters
        if parameters is not None
        else {"dst_ip": "198.51.100.77", "dst_port": 8443, "src_ip": "10.20.4.15"},
        blast_radius=BlastRadiusMetadata(
            scope_type="single_ip",
            estimated_affected_assets=1,
            reversible=True,
            sla_impact_risk="low",
        ),
        rollback_hint=rollback_hint,
        justification="Block corroborated C2 egress channel",
    )


@pytest.mark.unit
def test_evidence_record_verifies_payload_and_rejects_tampering() -> None:
    """Verify SHA-256 content addressing detects tampered payload bytes."""
    raw = b'{"event_type":"alert","dest_ip":"198.51.100.77"}'
    digest = compute_sha256(raw)
    record = EvidenceRecord(
        digest=digest,
        investigation_id=uuid4(),
        content_type="application/json",
        byte_size=len(raw),
        source_tool="suricata",
        collected_by="agent:specialist:network_security",
    )

    assert record.verify_payload(raw) is True
    assert record.verify_payload(raw + b" ") is False

    with pytest.raises(ValidationError, match="SHA-256"):
        EvidenceRef(digest="md5:1234", source_tool="suricata")

    with pytest.raises(ValidationError, match="timezone-aware"):
        EvidenceRef(
            digest=digest,
            source_tool="suricata",
            collected_at=datetime(2026, 12, 21, 8, 0, 0),
        )


@pytest.mark.unit
def test_security_event_validates_normalized_iocs_assets_and_hashes() -> None:
    """Verify normalized SecurityEvent captures telemetry metadata strictly."""
    raw_hash = compute_sha256('{"sid":2024001}')
    event = SecurityEvent(
        source_integration="suricata",
        event_type="ids_alert",
        title="Suspicious outbound C2 beacon detected",
        severity="high",
        raw_payload_hash=raw_hash,
        indicators=(
            IndicatorOfCompromise(ioc_type="ip", value=" 198.51.100.77 ", direction="outbound"),
        ),
        assets=(
            AssetRef(
                asset_id="host-app-01",
                asset_type="server",
                hostname="app-srv-01.internal",
                ip_address="10.20.4.15",
                environment="lab",
            ),
        ),
        mitre_techniques=("T1071.001",),
        occurred_at=datetime.now(UTC),
    )

    assert event.indicators[0].value == "198.51.100.77"
    assert event.raw_payload_hash == raw_hash

    with pytest.raises(ValidationError):
        IndicatorOfCompromise(ioc_type="ip", value="   ")

    with pytest.raises(ValidationError):
        SecurityEvent(
            source_integration="suricata",
            event_type="ids_alert",
            title="Extra field rejected",
            severity="low",
            raw_payload_hash=raw_hash,
            occurred_at=datetime.now(UTC),
            unexpected_field=True,  # type: ignore[call-arg]
        )


@pytest.mark.unit
def test_proposed_action_requires_rollback_for_writes_and_has_deterministic_digest() -> None:
    """Verify canonical parameter hashing is key-order invariant and writes require rollback."""
    inv_id = uuid4()
    action_a = _sample_proposed_action(
        investigation_id=inv_id,
        parameters={"src_ip": "10.20.4.15", "dst_ip": "198.51.100.77", "dst_port": 8443},
    )
    action_b = _sample_proposed_action(
        investigation_id=inv_id,
        parameters={"dst_port": 8443, "dst_ip": "198.51.100.77", "src_ip": "10.20.4.15"},
    )

    caller = "agent:execution:firewall_response"
    assert action_a.canonical_digest(caller) == action_b.canonical_digest(caller)

    with pytest.raises(ValidationError, match="rollback_hint"):
        _sample_proposed_action(rollback_hint="   ")


@pytest.mark.unit
def test_authorized_action_enforces_exact_grant_binding_and_ttl_limits() -> None:
    """Verify AuthorizedAction rejects parameter tampering, mismatches, and excessive TTLs."""
    action = _sample_proposed_action()
    caller = "agent:execution:firewall_response"
    now = datetime.now(UTC)

    grant = ExecutionGrant(
        nonce="a" * 64,
        action_digest=action.canonical_digest(caller),
        investigation_id=action.investigation_id,
        agent_id=caller,
        tool_id=action.tool_id,
        target_resource=action.target_resource,
        approved_by="human:analyst@sentinel.local",
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
        signature="ed25519-signature-placeholder-value",
        key_id="trust-key-2026-12",
    )

    authorized = AuthorizedAction(action=action, grant=grant)
    assert authorized.grant.approved_by == "human:analyst@sentinel.local"

    # Parameter tampering after grant minting MUST fail validation
    tampered_action = _sample_proposed_action(
        investigation_id=action.investigation_id,
        parameters={"dst_ip": "0.0.0.0/0", "dst_port": 8443, "src_ip": "10.20.4.15"},
    )
    with pytest.raises(ValidationError, match="action_digest"):
        AuthorizedAction(action=tampered_action, grant=grant)

    # Excessively long TTL (>300s) MUST fail validation
    with pytest.raises(ValidationError, match="TTL"):
        ExecutionGrant(
            nonce="b" * 64,
            action_digest=action.canonical_digest(caller),
            investigation_id=action.investigation_id,
            agent_id=caller,
            tool_id=action.tool_id,
            target_resource=action.target_resource,
            approved_by="policy",
            issued_at=now,
            expires_at=now + timedelta(seconds=600),
            signature="ed25519-signature-placeholder-value",
            key_id="trust-key-2026-12",
        )


@pytest.mark.unit
def test_agent_finding_enforces_evidence_lineage_and_confidence_bounds() -> None:
    """Verify §3.2 AgentFinding requires declared evidence refs and caps unsupported confidence."""
    inv_id = uuid4()
    ev_hash = compute_sha256("zeek flow record")
    proposed = _sample_proposed_action(investigation_id=inv_id)

    finding = AgentFinding(
        investigation_id=inv_id,
        agent_id="agent:specialist:network_security",
        agent_role="network_security",
        summary="Periodic outbound TLS beacons to known C2 IP",
        observed_facts=(
            ObservedFact(
                statement="Host 10.20.4.15 connected to 198.51.100.77:8443 every 60s",
                evidence_refs=(ev_hash,),
                source_tool="zeek",
            ),
        ),
        evidence_refs=(ev_hash,),
        inferred_conclusions=("Active C2 beacon established from internal app server",),
        confidence=0.92,
        unverified_hypotheses=("Initial entry may have occurred via vulnerable backup script",),
        recommended_actions=(proposed,),
    )
    assert finding.confidence == 0.92
    assert len(finding.recommended_actions) == 1

    # Citing undeclared evidence_ref fails
    with pytest.raises(ValidationError, match="not declared"):
        AgentFinding(
            investigation_id=inv_id,
            agent_id="agent:specialist:network_security",
            agent_role="network_security",
            summary="Missing evidence ref",
            observed_facts=(
                ObservedFact(
                    statement="Observed traffic",
                    evidence_refs=(ev_hash,),
                    source_tool="zeek",
                ),
            ),
            evidence_refs=(),
            confidence=0.8,
        )

    # High confidence without observed facts fails
    with pytest.raises(ValidationError, match=r"Confidence cannot exceed 0\.5"):
        AgentFinding(
            investigation_id=inv_id,
            agent_id="agent:specialist:network_security",
            agent_role="network_security",
            summary="Unsupported guess",
            confidence=0.85,
            unverified_hypotheses=("Pure speculation",),
        )


@pytest.mark.unit
def test_agent_envelope_enforces_hierarchical_routing_and_grant_requirement() -> None:
    """Verify hierarchical agent communication blocks unauthorized cross-tier routes."""
    inv_id = uuid4()
    wf_id = uuid4()
    trace_id = "0123456789abcdef0123456789abcdef"

    # Valid: control -> specialist
    env_ok = AgentEnvelope(
        investigation_id=inv_id,
        workflow_id=wf_id,
        trace_id=trace_id,
        sender_id="agent:control:supervisor",
        sender_category="control",
        recipient_id="agent:specialist:threat_intel",
        recipient_category="specialist",
        payload_type="InvestigateIOC",
        payload={"ip": "198.51.100.77"},
    )
    assert env_ok.recipient_category == "specialist"

    # Valid: control -> execution WITH execution_grant_id
    env_exec = AgentEnvelope(
        investigation_id=inv_id,
        workflow_id=wf_id,
        trace_id=trace_id,
        sender_id="agent:control:supervisor",
        sender_category="control",
        recipient_id="agent:execution:firewall_response",
        recipient_category="execution",
        payload_type="ExecuteRemediation",
        execution_grant_id=uuid4(),
    )
    assert env_exec.execution_grant_id is not None

    # Forbidden: specialist -> execution
    with pytest.raises((ValidationError, HierarchyViolationError), match="Forbidden"):
        AgentEnvelope(
            investigation_id=inv_id,
            workflow_id=wf_id,
            trace_id=trace_id,
            sender_id="agent:specialist:network_security",
            sender_category="specialist",
            recipient_id="agent:execution:firewall_response",
            recipient_category="execution",
            payload_type="DirectBlock",
        )

    # Forbidden: execution -> execution chaining
    with pytest.raises((ValidationError, HierarchyViolationError), match="Forbidden"):
        AgentEnvelope(
            investigation_id=inv_id,
            workflow_id=wf_id,
            trace_id=trace_id,
            sender_id="agent:execution:firewall_response",
            sender_category="execution",
            recipient_id="agent:execution:endpoint_containment",
            recipient_category="execution",
            payload_type="CascadeIsolate",
        )

    # Forbidden: control -> execution WITHOUT execution_grant_id
    with pytest.raises((ValidationError, HierarchyViolationError), match="execution_grant_id"):
        AgentEnvelope(
            investigation_id=inv_id,
            workflow_id=wf_id,
            trace_id=trace_id,
            sender_id="agent:control:supervisor",
            sender_category="control",
            recipient_id="agent:execution:firewall_response",
            recipient_category="execution",
            payload_type="ExecuteRemediation",
        )
