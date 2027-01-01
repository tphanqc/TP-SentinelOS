"""Unit tests for SimulatedFirewall containment, verification, rollback, and safety invariants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest

from core.schemas.actions import BlastRadiusMetadata, ExecutionGrant, ProposedAction
from core.storage.evidence_store import EvidenceStore
from integrations.firewalls import (
    ActiveConnection,
    FirewallAuthorizationError,
    FirewallProhibitedOperationError,
    FirewallRule,
    SimulatedFirewall,
)
from intelligence.knowledge_graph import KnowledgeGraphService
from intelligence.knowledge_graph.ontology import EdgeType
from security.approval.service import ApprovalService
from security.audit.ledger import AuditEventType, AuditLedger
from security.audit.verifier import verify_chain_integrity
from security.identity.keys import Ed25519KeyManager


def _make_action(
    *,
    inv_id: UUID,
    tool_id: str,
    target_resource: str = "device:fw-lab-01",
    parameters: dict[str, Any] | None = None,
) -> ProposedAction:
    return ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:execution:remediation",
        tool_id=tool_id,
        mode="privileged_write",
        target_resource=target_resource,
        environment="lab",
        parameters=parameters or {},
        blast_radius=BlastRadiusMetadata(
            scope_type="single_ip",
            estimated_affected_assets=1,
            reversible=True,
        ),
        rollback_hint="Restore previous firewall snapshot",
        justification="Contain corroborated C2 egress in lab",
    )


# ---------------------------------------------------------------------------
# End-to-End C2 Containment, Active Session Termination, Verification & Rollback
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_simulated_firewall_containment_verification_and_exact_snapshot_rollback() -> None:
    """Test C2 block rule, session termination, packet drop check, replay block & rollback."""
    key_mgr = Ed25519KeyManager()
    audit = AuditLedger()
    approvals = ApprovalService(key_manager=key_mgr, audit_ledger=audit)
    evidence = EvidenceStore()
    kg = KnowledgeGraphService()
    inv_id = uuid4()

    fw = SimulatedFirewall(
        firewall_id="fw-lab-01",
        target_resource="device:fw-lab-01",
        environment="lab",
        can_write=True,
        approval_service=approvals,
        evidence_store=evidence,
        audit_ledger=audit,
        knowledge_graph=kg,
    )

    baseline_snap_id = fw.latest_snapshot_id
    baseline_hash = fw.config_sha256
    assert fw.revision == 0
    assert len(fw.list_rules()) == 4

    # Sync firewall & zones into Knowledge Graph
    nodes_up, edges_up = await fw.sync_topology_to_graph(investigation_id=inv_id)
    assert nodes_up == 4  # 1 firewall + 3 zones
    assert edges_up == 3
    prot_edges = await kg.get_edges(
        source_id="NetworkSegment:corp-internal",
        edge_type=EdgeType.PROTECTED_BY,
    )
    assert len(prot_edges) == 1
    assert prot_edges[0].target_id == "Device:fw-lab-01"

    # Seed active C2 connection + unrelated benign HTTPS connection
    c2_conn = fw.register_active_connection(
        ActiveConnection(
            connection_id="conn-c2-beacon",
            src_ip="10.10.20.15",
            src_port=51422,
            dst_ip="198.51.100.77",
            dst_port=443,
            proto="tcp",
            bytes_sent=128000,
            bytes_received=4200,
            matched_rule_id="base-allow-egress-https",
        )
    )
    benign_conn = fw.register_active_connection(
        ActiveConnection(
            connection_id="conn-benign-web",
            src_ip="10.10.20.15",
            src_port=51499,
            dst_ip="192.0.2.50",
            dst_port=443,
            proto="tcp",
            bytes_sent=2048,
            bytes_received=64000,
            matched_rule_id="base-allow-egress-https",
        )
    )

    # Pre-containment: C2 flow is ALLOWED and active
    pre_eval = fw.simulate_packet("10.10.20.15", "198.51.100.77", 443, "tcp")
    assert pre_eval.verdict == "allowed"
    assert pre_eval.src_zone == "corp-internal"
    assert pre_eval.dst_zone == "external"
    pre_verify = fw.verify_flow_blocked(
        "10.10.20.15", "198.51.100.77", 443, "tcp", investigation_id=inv_id
    )
    assert pre_verify.blocked is False
    assert pre_verify.remaining_active_connections == 1

    # Read-only staging dry-run identifies affected C2 session without mutating state
    staged = fw.stage_block_rule(
        dst_cidr="198.51.100.77",
        dst_port=443,
        proto="tcp",
        priority=100,
        description="Block C2 IP",
    )
    assert staged.affected_active_connections == (c2_conn.connection_id,)
    assert fw.revision == 0

    # Mint real Ed25519-signed ExecutionGrant via ApprovalService
    block_action = _make_action(
        inv_id=inv_id,
        tool_id="firewall.apply_block_rule",
        parameters={"dst_cidr": "198.51.100.77/32", "dst_port": 443, "proto": "tcp"},
    )
    block_grant = approvals.mint_execution_grant(
        action=block_action,
        agent_id="agent:execution:remediation",
        approved_by="human:soc-lead",
        decision="allow",
    )

    # Apply block rule -> terminates active C2 session, preserves benign session
    res = await fw.add_block_rule(
        dst_cidr="198.51.100.77",
        dst_port=443,
        proto="tcp",
        priority=100,
        rule_id="block-c2-198-51-100-77",
        description="Contain Cobalt Strike C2 egress",
        grant=block_grant,
        proposed_action=block_action,
        investigation_id=inv_id,
    )
    assert res.revision == 1
    assert res.previous_snapshot_id == baseline_snap_id
    assert res.terminated_connections == (c2_conn.connection_id,)
    assert evidence.exists(res.evidence_digest)
    assert fw.config_sha256 != baseline_hash

    # Verify benign session untouched, C2 session terminated
    live_ids = {c.connection_id for c in fw.list_active_connections(include_terminated=False)}
    assert live_ids == {benign_conn.connection_id}

    # Post-containment synthetic packet & flow verification
    post_verify = fw.verify_flow_blocked(
        "10.10.20.15", "198.51.100.77", 443, "tcp", investigation_id=inv_id
    )
    assert post_verify.blocked is True
    assert post_verify.packet_evaluation.verdict == "blocked"
    assert post_verify.packet_evaluation.matched_rule_id == "block-c2-198-51-100-77"
    assert post_verify.remaining_active_connections == 0
    assert evidence.exists(post_verify.evidence_digest)

    # Benign destination still ALLOWED
    benign_eval = fw.simulate_packet("10.10.20.15", "192.0.2.50", 443, "tcp")
    assert benign_eval.verdict == "allowed"

    # Replaying the exact same ExecutionGrant MUST fail (single-use anti-replay)
    with pytest.raises(FirewallAuthorizationError):
        await fw.add_block_rule(
            dst_cidr="203.0.113.99",
            grant=block_grant,
            proposed_action=block_action,
            investigation_id=inv_id,
        )

    # Exact snapshot rollback back to rev-0 baseline!
    rollback_action = _make_action(
        inv_id=inv_id,
        tool_id="firewall.restore_snapshot",
        parameters={"snapshot_id": baseline_snap_id},
    )
    rollback_grant = approvals.mint_execution_grant(
        action=rollback_action,
        agent_id="agent:execution:remediation",
        approved_by="human:soc-lead",
        decision="allow",
    )
    rb_res = await fw.restore_snapshot(
        baseline_snap_id,
        grant=rollback_grant,
        reason="false_positive_rollback",
        proposed_action=rollback_action,
        investigation_id=inv_id,
    )
    assert rb_res.revision == 2
    assert fw.config_sha256 == baseline_hash
    assert len(fw.list_rules()) == 4
    assert fw.simulate_packet("10.10.20.15", "198.51.100.77", 443, "tcp").verdict == "allowed"

    # Audit ledger hash chain integrity verified across all grants, executions, and rollback
    chain_report = verify_chain_integrity(await audit.list_all_ordered())
    assert chain_report.valid is True
    assert chain_report.checked_count >= 4


# ---------------------------------------------------------------------------
# Read/Write Separation, Grant Binding & Permanently Prohibited Operations
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_simulated_firewall_read_write_separation_and_prohibited_operations() -> None:
    """Verify read-only mode, grant target/tool/expiry checks, disable_firewall & allow-any-any."""
    audit = AuditLedger()
    inv_id = uuid4()
    now = datetime.now(UTC)

    def _raw_grant(
        *,
        tool_id: str = "firewall.apply_block_rule",
        target_resource: str = "device:fw-lab-02",
        expired: bool = False,
    ) -> ExecutionGrant:
        issued = now - timedelta(minutes=4) if expired else now
        expires = now - timedelta(minutes=1) if expired else now + timedelta(minutes=4)
        return ExecutionGrant(
            nonce=uuid4().hex,
            action_digest="sha256:" + "e" * 64,
            investigation_id=inv_id,
            agent_id="agent:execution:remediation",
            tool_id=tool_id,
            target_resource=target_resource,
            decision="allow",
            approved_by="human:soc-lead",
            issued_at=issued,
            expires_at=expires,
            signature="ed25519:unit-test-signature",
            key_id="trust-key-v1",
        )

    # 1. Read-only firewall permits inspection & verification, blocks all writes
    ro_fw = SimulatedFirewall(firewall_id="fw-ro-01", can_write=False)
    assert len(ro_fw.list_rules()) == 4
    assert ro_fw.simulate_packet("10.0.0.5", "198.51.100.77", 443, "tcp").verdict == "allowed"
    with pytest.raises(FirewallAuthorizationError, match="read-only"):
        await ro_fw.add_block_rule(
            dst_cidr="198.51.100.77",
            grant=_raw_grant(target_resource="device:fw-ro-01"),
        )

    # 2. Write-enabled firewall enforces target_resource, tool_id, and expiry
    rw_fw = SimulatedFirewall(firewall_id="fw-lab-02", can_write=True, audit_ledger=audit)

    with pytest.raises(FirewallAuthorizationError, match="expired"):
        await rw_fw.add_block_rule(
            dst_cidr="198.51.100.77",
            grant=_raw_grant(expired=True),
        )

    with pytest.raises(FirewallAuthorizationError, match="does not match firewall"):
        await rw_fw.add_block_rule(
            dst_cidr="198.51.100.77",
            grant=_raw_grant(target_resource="device:fw-other-99"),
        )

    with pytest.raises(FirewallAuthorizationError, match="not permitted for firewall operation"):
        await rw_fw.add_block_rule(
            dst_cidr="198.51.100.77",
            grant=_raw_grant(tool_id="firewall.restore_snapshot"),
        )

    # 3. `disable_firewall` is PERMANENTLY rejected even with a valid grant, and audited
    with pytest.raises(FirewallProhibitedOperationError, match="Permanently prohibited"):
        await rw_fw.disable_firewall(grant=_raw_grant(), investigation_id=inv_id)
    denied_events = await audit.list_records(event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT)
    assert len(denied_events) == 1
    assert denied_events[0].details["action"] == "firewall.disable_firewall"

    # 4. `allow any to any` rule is permanently rejected by schema invariant
    with pytest.raises(FirewallProhibitedOperationError, match="allow any to any"):
        FirewallRule(
            rule_id="bad-allow-all",
            priority=1,
            action="allow",
            src_cidr="0.0.0.0/0",
            dst_cidr="0.0.0.0/0",
            proto="any",
        )
