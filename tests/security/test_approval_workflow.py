"""Unit tests for human-in-the-loop approvals, dual control, and anti-replay ExecutionGrants."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from core.schemas.actions import BlastRadiusMetadata, ProposedAction
from security.approval import (
    ApprovalAlreadyFinalizedError,
    ApprovalExpiredError,
    ApprovalService,
    ApprovalStatus,
    ApproverAuthorizationError,
    GrantExpiredError,
    GrantReplayError,
    GrantTamperError,
    GrantVerificationError,
    HumanApprover,
)
from security.audit import AuditEventType, AuditLedger, AuditVerifier
from security.identity import Ed25519KeyManager
from security.risk_engine import RiskEngine, RiskScoringContext


def _make_firewall_action(
    *,
    dst_ip: str = "198.51.100.77",
    dst_port: int = 8443,
    target_resource: str = "device:fw-prod-01",
    investigation_id: Any = None,
) -> ProposedAction:
    return ProposedAction(
        investigation_id=investigation_id or uuid4(),
        proposed_by="agent:execution:firewall_response",
        tool_id="firewall.apply_block_rule",
        mode="privileged_write",
        target_resource=target_resource,
        environment="prod",
        parameters={"src_ip": "10.20.4.15", "dst_ip": dst_ip, "dst_port": dst_port},
        blast_radius=BlastRadiusMetadata(
            scope_type="service",
            estimated_affected_assets=3,
            reversible=True,
            sla_impact_risk="medium",
        ),
        rollback_hint="Remove block rule fw-rule-8443 via firewall.rollback_rule",
        justification="Block corroborated outbound C2 beacon destination",
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_approval_lifecycle_single_use_grant_and_replay_protection() -> None:
    """Verify full approval -> grant mint -> consume once -> replay blocked & audited."""
    t0 = datetime(2026, 12, 26, 8, 0, tzinfo=UTC)
    audit = AuditLedger()
    service = ApprovalService(audit_ledger=audit)
    risk_engine = RiskEngine()

    action = _make_firewall_action()
    risk = risk_engine.evaluate(
        action,
        RiskScoringContext(
            verified_evidence_confidence=0.82,
            corroboration_count=2,
            incident_severity="high",
        ),
    )

    req = await service.create_request(
        action=action,
        agent_id="agent:execution:firewall_response",
        risk_assessment=risk,
        evidence_summary="Suricata alert + OpenCTI malicious IP match (confidence 0.82)",
        evidence_refs=("sha256:" + "a" * 64,),
        ttl_seconds=600,
        trace_id="trace-appr-1",
        now=t0,
    )
    assert req.status == ApprovalStatus.PENDING
    assert req.grant is None
    assert req.risk_assessment.composite_score == risk.composite_score
    assert len(service.list_pending(now=t0)) == 1

    approver = HumanApprover(
        principal_id="human:alice",
        role="soc_approver",
        display_name="Alice (SOC Lead)",
    )
    approved = await service.approve(
        req.approval_id,
        approver=approver,
        comment="Verified IOC in OpenCTI; proceed with temporary block",
        grant_ttl_seconds=120,
        trace_id="trace-appr-1",
        now=t0 + timedelta(seconds=30),
    )
    assert approved.status == ApprovalStatus.APPROVED
    assert approved.grant is not None
    assert approved.grant.approved_by == "human:alice"
    assert len(service.list_pending(now=t0 + timedelta(seconds=30))) == 0

    # First consumption succeeds and returns verified AuthorizedAction
    authorized = await service.verify_and_consume_grant(
        approved.grant,
        action,
        trace_id="trace-appr-1",
        now=t0 + timedelta(seconds=40),
    )
    assert authorized.grant.grant_id == approved.grant.grant_id
    assert authorized.action.action_id == action.action_id

    # Second consumption (replay attack!) MUST be blocked
    with pytest.raises(GrantReplayError, match="replay blocked"):
        await service.verify_and_consume_grant(
            approved.grant,
            action,
            trace_id="trace-appr-1",
            now=t0 + timedelta(seconds=45),
        )

    # Audit chain remains intact and recorded the replay attempt as a violation
    verifier = AuditVerifier(audit)
    check = await verifier.verify_chain(raise_on_tamper=True)
    assert check.valid is True
    records = await audit.list_all_ordered()
    event_types = [r.event_type for r in records]
    assert AuditEventType.APPROVAL_REQUESTED in event_types
    assert AuditEventType.APPROVAL_DECIDED in event_types
    assert AuditEventType.GRANT_MINTED in event_types
    assert AuditEventType.GRANT_CONSUMED in event_types
    assert AuditEventType.POLICY_VIOLATION_ATTEMPT in event_types


@pytest.mark.unit
@pytest.mark.asyncio
async def test_concurrent_replay_race_allows_strictly_one_consumption() -> None:
    """Verify atomic nonce consumption allows exactly 1 execution under concurrent replays."""
    t0 = datetime(2026, 12, 26, 8, 0, tzinfo=UTC)
    service = ApprovalService()
    action = _make_firewall_action()
    grant = service.mint_execution_grant(
        action=action,
        agent_id="agent:execution:firewall_response",
        approved_by="human:alice",
        now=t0,
    )

    async def attempt() -> str:
        try:
            await service.verify_and_consume_grant(grant, action, now=t0 + timedelta(seconds=5))
            return "ok"
        except GrantReplayError:
            return "replay_blocked"

    outcomes = await asyncio.gather(*(attempt() for _ in range(10)))
    assert outcomes.count("ok") == 1
    assert outcomes.count("replay_blocked") == 9


@pytest.mark.unit
@pytest.mark.asyncio
async def test_post_approval_parameter_tamper_forged_sig_expiry_and_revocation() -> None:
    """Verify parameter tampering, forged signature, expired grant, and revoked key all fail."""
    t0 = datetime(2026, 12, 26, 8, 0, tzinfo=UTC)
    key_mgr = Ed25519KeyManager(initial_key_id="kid-approval-1", now=t0)
    service = ApprovalService(key_manager=key_mgr)

    action = _make_firewall_action(dst_ip="198.51.100.77", dst_port=8443)
    grant = service.mint_execution_grant(
        action=action,
        agent_id="agent:execution:firewall_response",
        approved_by="human:alice",
        ttl_seconds=120,
        now=t0,
    )

    # 1. Single-parameter tamper after approval (dst_port changed 8443 -> 443)
    tampered_action = _make_firewall_action(
        dst_ip="198.51.100.77",
        dst_port=443,
        investigation_id=action.investigation_id,
    )
    with pytest.raises(GrantTamperError):
        await service.verify_and_consume_grant(
            grant,
            tampered_action,
            now=t0 + timedelta(seconds=10),
        )

    # 2. Target resource tamper after approval
    tampered_target = _make_firewall_action(
        dst_ip="198.51.100.77",
        dst_port=8443,
        target_resource="device:fw-prod-02",
        investigation_id=action.investigation_id,
    )
    with pytest.raises(GrantTamperError):
        await service.verify_and_consume_grant(
            grant,
            tampered_target,
            now=t0 + timedelta(seconds=10),
        )

    # 3. Forged Ed25519 signature
    forged_grant = grant.model_copy(update={"signature": "A" * 86})
    with pytest.raises(GrantVerificationError, match="signature verification failed"):
        await service.verify_and_consume_grant(
            forged_grant,
            action,
            now=t0 + timedelta(seconds=10),
        )

    # 4. Expired grant rejected
    with pytest.raises(GrantExpiredError):
        await service.verify_and_consume_grant(
            grant,
            action,
            now=t0 + timedelta(seconds=121),
        )

    # 5. Revoked signing key rejects previously minted grant
    key_mgr.revoke_key("kid-approval-1")
    with pytest.raises(GrantVerificationError, match="revoked"):
        await service.verify_and_consume_grant(
            grant,
            action,
            now=t0 + timedelta(seconds=10),
        )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_dual_control_ttl_expiration_denial_and_agent_self_approval_block() -> None:
    """Verify dual control requires two distinct humans, TTL expiry, denial, and RBAC."""
    t0 = datetime(2026, 12, 26, 8, 0, tzinfo=UTC)
    service = ApprovalService()
    risk = RiskEngine().evaluate(_make_firewall_action())

    alice = HumanApprover(principal_id="human:alice", role="soc_approver")
    bob = HumanApprover(principal_id="human:bob", role="platform_admin")

    # 1. Non-human agent principal cannot construct HumanApprover
    with pytest.raises(ValidationError):
        HumanApprover(principal_id="agent:control:supervisor", role="soc_approver")

    # 2. Dual-control requires 2 distinct approvers
    action1 = _make_firewall_action()
    req_dual = await service.create_request(
        action=action1,
        agent_id="agent:execution:firewall_response",
        risk_assessment=risk,
        evidence_summary="Critical prod edge firewall containment",
        required_approvals=2,
        ttl_seconds=300,
        now=t0,
    )
    after_first = await service.approve(
        req_dual.approval_id,
        approver=alice,
        now=t0 + timedelta(seconds=10),
    )
    assert after_first.status == ApprovalStatus.PENDING
    assert after_first.grant is None

    # Same approver cannot satisfy second slot
    with pytest.raises(ApproverAuthorizationError, match="distinct second approver"):
        await service.approve(
            req_dual.approval_id,
            approver=alice,
            now=t0 + timedelta(seconds=20),
        )

    # Second distinct human approver finalizes and mints grant
    after_second = await service.approve(
        req_dual.approval_id,
        approver=bob,
        now=t0 + timedelta(seconds=30),
    )
    assert after_second.status == ApprovalStatus.APPROVED
    assert after_second.grant is not None
    assert after_second.grant.approved_by == "human:alice,human:bob"

    # 3. TTL expiration blocks late approval
    req_exp = await service.create_request(
        action=_make_firewall_action(),
        agent_id="agent:execution:firewall_response",
        risk_assessment=risk,
        evidence_summary="Expiring test request",
        ttl_seconds=60,
        now=t0,
    )
    with pytest.raises(ApprovalExpiredError):
        await service.approve(
            req_exp.approval_id,
            approver=alice,
            now=t0 + timedelta(seconds=61),
        )
    expired_view = service.get_request(req_exp.approval_id, now=t0 + timedelta(seconds=61))
    assert expired_view is not None
    assert expired_view.status == ApprovalStatus.EXPIRED

    # 4. Denial finalizes request with no grant and blocks later approval
    req_deny = await service.create_request(
        action=_make_firewall_action(),
        agent_id="agent:execution:firewall_response",
        risk_assessment=risk,
        evidence_summary="False-positive alert",
        ttl_seconds=300,
        now=t0,
    )
    denied = await service.deny(
        req_deny.approval_id,
        approver=alice,
        comment="Benign scanner traffic",
        now=t0 + timedelta(seconds=15),
    )
    assert denied.status == ApprovalStatus.DENIED
    assert denied.grant is None
    with pytest.raises(ApprovalAlreadyFinalizedError):
        await service.approve(
            req_deny.approval_id,
            approver=bob,
            now=t0 + timedelta(seconds=20),
        )
