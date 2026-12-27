"""Week 1 Foundation Milestone Integration Test Suite.

Exercises the complete Week 1 foundation end-to-end:
SentinelCore -> ModelRouter -> AgentRunner -> TrustEngine (Identity -> Prohibited
-> OPA/Local Policy -> 5D Risk -> Approval/Grant -> SQLite AuditLedger) ->
EvidenceStore -> DurableWorkflowEngine -> AuditVerifier.verify_chain().
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import SecretStr

from core.agent_registry import AgentDescriptor, ModelPreference
from core.configuration import load_settings
from core.models import DeterministicMockAdapter, ModelRouter, ToolCallProposal, ToolDefinition
from core.orchestration import StepOutcome, WorkflowRunSnapshot, WorkflowState
from core.runtime import (
    AgentRunner,
    BaseAgent,
    ExecutionContext,
    SentinelCore,
    ToolExecutionResult,
)
from core.schemas.actions import BlastRadiusMetadata, ProposedAction
from core.schemas.evidence import compute_sha256
from core.storage import AssetInventory, AssetRecord, AsyncUnitOfWork, EvidenceStore
from security.approval import GrantReplayError, HumanApprover
from security.audit import AuditEventType, AuditLedger, AuditVerifier
from security.identity import Ed25519KeyManager
from security.policy_engine import OpaPolicyClient
from security.risk_engine import RiskScoringContext
from security.trust_engine import AuthorizationContext, TrustEngine, strictest_decision


class _NetworkSecurityMilestoneAgent(BaseAgent):
    """Test specialist agent proposing read-only flow inspection and prohibited/write actions."""

    def system_prompt(self, context: ExecutionContext) -> str:
        return "Analyze network telemetry and return evidence-backed findings."

    def available_tools(self, context: ExecutionContext) -> tuple[ToolDefinition, ...]:
        return (
            ToolDefinition(
                name="network.flow.read",
                description="Read Zeek network flow logs",
                input_schema={"type": "object", "properties": {"target": {"type": "string"}}},
            ),
            ToolDefinition(
                name="credential.export",
                description="Prohibited action test",
                input_schema={"type": "object"},
            ),
        )


class _TrustInterceptedToolGateway:
    """ToolGatewayPort adapter enforcing mandatory TrustEngine authorization + grant use."""

    def __init__(
        self,
        *,
        trust_engine: TrustEngine,
        evidence_store: EvidenceStore,
        agent_tokens: dict[str, str],
        now: datetime,
    ) -> None:
        self._trust = trust_engine
        self._evidence = evidence_store
        self._tokens = agent_tokens
        self._now = now
        self.executed_tools: list[str] = []
        self.denied_tools: list[str] = []

    async def invoke_tool(
        self,
        *,
        context: ExecutionContext,
        proposal: ToolCallProposal,
    ) -> ToolExecutionResult:
        target = str(proposal.arguments.get("target", "host:lab-web-01"))
        action = ProposedAction(
            investigation_id=context.investigation_id,
            proposed_by=context.agent_id,
            tool_id=proposal.tool_name,
            mode="read_only",
            target_resource=target,
            environment="lab",
            parameters=dict(proposal.arguments),
            blast_radius=BlastRadiusMetadata(
                scope_type="single_ip",
                estimated_affected_assets=1,
                reversible=True,
                sla_impact_risk="low",
            ),
            justification="Investigate suspicious outbound flow telemetry",
        )
        decision = await self._trust.authorize_action(
            agent_token=self._tokens[context.agent_id],
            action=action,
            context=AuthorizationContext(
                task_type="investigation",
                risk_context=RiskScoringContext(
                    verified_evidence_confidence=0.95,
                    corroboration_count=3,
                    incident_severity="low",
                ),
                trace_id=context.trace_id or "unknown",
            ),
            now=self._now,
        )

        if decision.is_denied:
            self.denied_tools.append(proposal.tool_name)
            return ToolExecutionResult(
                call_id=proposal.call_id,
                tool_name=proposal.tool_name,
                status="denied",
                error="; ".join(decision.reasons),
            )

        if decision.requires_approval and decision.approval_request is not None:
            return ToolExecutionResult(
                call_id=proposal.call_id,
                tool_name=proposal.tool_name,
                status="approval_required",
                approval_id=str(decision.approval_request.approval_id),
            )

        assert decision.is_authorized and decision.grant is not None
        # Consume the single-use grant inside the execution boundary
        await self._trust.verify_and_consume_grant(
            decision.grant,
            action,
            trace_id=context.trace_id or "unknown",
            now=self._now + timedelta(seconds=1),
        )
        self.executed_tools.append(proposal.tool_name)

        stored = self._evidence.put(
            json.dumps({"dst_ip": "198.51.100.77", "interval_sec": 60}).encode(),
            investigation_id=context.investigation_id,
            content_type="application/json",
            source_tool=proposal.tool_name,
            collected_by=context.agent_id,
        )
        return ToolExecutionResult(
            call_id=proposal.call_id,
            tool_name=proposal.tool_name,
            status="succeeded",
            output={"dst_ip": "198.51.100.77", "interval_sec": 60},
            evidence_refs=(stored.digest,),
        )


def _seed_assets() -> AssetInventory:
    inventory = AssetInventory()
    inventory.upsert(
        AssetRecord(
            asset_id="lab-web-01",
            kind="host",
            name="Lab Web Server",
            environment="lab",
            criticality_score=20,
            data_classification="public",
            owner="soc-lab",
            ip_addresses=("10.20.4.15",),
            hostname="lab-web-01.local",
        )
    )
    inventory.upsert(
        AssetRecord(
            asset_id="stg-app-01",
            kind="server",
            name="Staging App Server",
            environment="staging",
            criticality_score=50,
            data_classification="internal",
            owner="platform-eng",
            ip_addresses=("10.30.1.10",),
            hostname="stg-app-01.local",
        )
    )
    inventory.upsert(
        AssetRecord(
            asset_id="fw-prod-01",
            kind="firewall",
            name="Production Edge Firewall",
            environment="prod",
            criticality_score=90,
            data_classification="confidential",
            owner="netsec",
            ip_addresses=("10.100.0.1",),
            hostname="fw-prod-01.corp",
        )
    )
    return inventory


@pytest.mark.integration
@pytest.mark.asyncio
async def test_week1_foundation_milestone_end_to_end() -> None:
    """Verify SentinelCore -> ModelRouter -> AgentRunner -> TrustEngine -> AuditVerifier."""
    t0 = datetime(2026, 12, 26, 16, 0, tzinfo=UTC)
    inv_id = uuid4()
    workflow_id = uuid4()

    # 1. Boot SentinelCore with SQLite, InMemoryEventBus, ModelRouter, Assets, and Telemetry
    settings = load_settings(
        env="test",
        database_url=SecretStr("sqlite+aiosqlite:///:memory:"),
        in_memory_event_bus=True,
    )
    mock_llm = DeterministicMockAdapter(model_id="mock-analyst-v1", locality="local")
    router = ModelRouter()
    router.register_adapter(mock_llm)

    core = SentinelCore(
        settings=settings,
        model_router=router,
        asset_inventory=_seed_assets(),
        auto_create_tables=True,
    )
    await core.start()

    try:
        readiness = await core.check_readiness()
        assert readiness.ready is True

        async with AsyncUnitOfWork(core.db) as uow:
            await uow.investigations.create(
                investigation_id=inv_id,
                title="Suspicious outbound C2 beacon from lab-web-01",
                severity="high",
            )

        # 2. Wire unified TrustEngine backed by SentinelCore's durable SQLite DB & telemetry
        key_mgr = Ed25519KeyManager(initial_key_id="kid-milestone-1", now=t0)
        audit_ledger = AuditLedger(db=core.db)
        trust = TrustEngine(
            key_manager=key_mgr,
            audit_ledger=audit_ledger,
            asset_inventory=core.asset_inventory,
            telemetry=core.telemetry,
        )

        # 3. Register specialist & execution agents in AgentRegistry
        net_desc = AgentDescriptor(
            agent_id="agent:specialist:network_security",
            name="Network Security Agent",
            role="network_security",
            category="specialist",
            version="1.0.0",
            capabilities=("network.flow.analysis",),
            permitted_skills=("network.flow.read",),
            model_preference=ModelPreference(preferred_profile="network_analyst"),
            input_schema_ref="core.schemas.messages:AgentEnvelope",
            output_schema_ref="core.schemas.findings:AgentFinding",
        )
        fw_desc = AgentDescriptor(
            agent_id="agent:execution:firewall_response",
            name="Firewall Response Agent",
            role="firewall_response",
            category="execution",
            version="1.0.0",
            capabilities=("firewall.block",),
            permitted_skills=("firewall.apply_block_rule",),
            model_preference=ModelPreference(preferred_profile="log_classifier"),
            input_schema_ref="core.schemas.messages:AgentEnvelope",
            output_schema_ref="core.schemas.findings:AgentFinding",
        )
        core.agent_registry.register(net_desc)
        core.agent_registry.register(fw_desc)

        # 4. Issue scoped Ed25519 JWTs for both agents
        net_token, _ = trust.identity_service.issue_token(
            agent_id=net_desc.agent_id,
            agent_category="specialist",
            investigation_id=inv_id,
            task_id="task-investigate-flows",
            scopes=("network.flow.read", "credential.export"),
            resource_scope=("host:lab-web-01",),
            now=t0,
        )
        fw_token, _ = trust.identity_service.issue_token(
            agent_id=fw_desc.agent_id,
            agent_category="execution",
            investigation_id=inv_id,
            task_id="task-contain-c2",
            scopes=("firewall.apply_block_rule",),
            resource_scope=("device:fw-prod-01",),
            now=t0,
        )

        # 5. Script LLM turns: (1) allowed read_only + prohibited credential.export -> (2) finding
        mock_llm.enqueue_response(
            content="",
            tool_calls=(
                ToolCallProposal(
                    call_id="call-read-1",
                    tool_name="network.flow.read",
                    arguments={"target": "host:lab-web-01", "dst_ip": "198.51.100.77"},
                ),
                ToolCallProposal(
                    call_id="call-bad-2",
                    tool_name="credential.export",
                    arguments={"target": "host:lab-web-01"},
                ),
            ),
            finish_reason="tool_calls",
        )
        expected_evidence_digest = compute_sha256(
            json.dumps({"dst_ip": "198.51.100.77", "interval_sec": 60}).encode()
        )
        mock_llm.enqueue_response(
            content=json.dumps(
                {
                    "summary": "Periodic outbound C2 beacon observed from lab-web-01.",
                    "observed_facts": [
                        {
                            "statement": "60s beacon to 198.51.100.77 confirmed in flow logs",
                            "source_tool": "network.flow.read",
                            "evidence_refs": [expected_evidence_digest],
                        }
                    ],
                    "evidence_refs": [expected_evidence_digest],
                    "inferred_conclusions": ["Likely C2 beacon requiring firewall block"],
                    "confidence": 0.91,
                    "unverified_hypotheses": ["Initial access vector unknown"],
                    "recommended_actions": [],
                }
            ),
            finish_reason="stop",
        )

        # 6. Execute DurableWorkflowEngine step running AgentRunner -> TrustEngine
        gateway = _TrustInterceptedToolGateway(
            trust_engine=trust,
            evidence_store=core.evidence_store,
            agent_tokens={net_desc.agent_id: net_token},
            now=t0,
        )
        runner = AgentRunner(
            model_router=core.model_router,
            tool_gateway=gateway,
            telemetry=core.telemetry,
        )
        net_agent = _NetworkSecurityMilestoneAgent(net_desc)

        async def _created_handler(snap: WorkflowRunSnapshot) -> StepOutcome:
            return StepOutcome(next_state=WorkflowState.PLANNING)

        async def _planning_handler(snap: WorkflowRunSnapshot) -> StepOutcome:
            return StepOutcome(next_state=WorkflowState.INVESTIGATING)

        async def _investigate_handler(snap: WorkflowRunSnapshot) -> StepOutcome:
            ctx = ExecutionContext(
                investigation_id=inv_id,
                workflow_id=workflow_id,
                agent_id=net_desc.agent_id,
                task_id="task-investigate-flows",
                trace_id="trace-milestone-001",
                agent_identity_token=SecretStr(net_token),
            )
            run_res = await runner.run(net_agent, ctx, {"alert_ip": "10.20.4.15"})
            return StepOutcome(
                next_state=WorkflowState.CORRELATING,
                context_updates={
                    "summary": run_res.finding.summary,
                    "confidence": run_res.finding.confidence,
                    "evidence_refs": list(run_res.evidence_refs_collected),
                },
            )

        core.workflow_engine.register_handler(WorkflowState.CREATED, _created_handler)
        core.workflow_engine.register_handler(WorkflowState.PLANNING, _planning_handler)
        core.workflow_engine.register_handler(WorkflowState.INVESTIGATING, _investigate_handler)

        wf_run = await core.workflow_engine.start_workflow(
            investigation_id=inv_id,
            run_id=workflow_id,
            initial_context={"alert": "suspicious-outbound-beacon"},
        )
        wf_run = await core.workflow_engine.step_once(wf_run.workflow_run_id)
        wf_run = await core.workflow_engine.step_once(wf_run.workflow_run_id)
        wf_run = await core.workflow_engine.step_once(wf_run.workflow_run_id)
        assert wf_run.current_state == WorkflowState.CORRELATING
        assert gateway.executed_tools == ["network.flow.read"]
        assert gateway.denied_tools == ["credential.export"]
        assert len(wf_run.context["evidence_refs"]) == 1

        # 7. Privileged write hits REQUIRE_APPROVAL -> human approves -> grant consumed once
        block_action = ProposedAction(
            investigation_id=inv_id,
            proposed_by=fw_desc.agent_id,
            tool_id="firewall.apply_block_rule",
            mode="privileged_write",
            target_resource="device:fw-prod-01",
            environment="prod",
            parameters={"src_ip": "10.20.4.15", "dst_ip": "198.51.100.77", "dst_port": 8443},
            blast_radius=BlastRadiusMetadata(
                scope_type="service",
                estimated_affected_assets=3,
                reversible=True,
                sla_impact_risk="medium",
            ),
            rollback_hint="Remove rule via firewall.rollback_rule",
            justification="Contain confirmed outbound C2 beacon",
        )
        decision = await trust.authorize_action(
            agent_token=fw_token,
            action=block_action,
            context=AuthorizationContext(
                task_type="containment",
                risk_context=RiskScoringContext(
                    verified_evidence_confidence=0.91,
                    corroboration_count=2,
                    incident_severity="high",
                ),
                evidence_summary="Network flow beacon confirmed (0.91 confidence)",
                evidence_refs=tuple(wf_run.context["evidence_refs"]),
                trace_id="trace-milestone-001",
            ),
            now=t0 + timedelta(seconds=10),
        )
        assert decision.requires_approval is True
        assert decision.approval_request is not None
        assert decision.grant is None

        approver = HumanApprover(principal_id="human:soc_lead", role="soc_approver")
        approved_req = await trust.approval_service.approve(
            decision.approval_request.approval_id,
            approver=approver,
            comment="Confirmed C2 IOC; execute containment",
            trace_id="trace-milestone-001",
            now=t0 + timedelta(seconds=20),
        )
        assert approved_req.grant is not None

        authorized = await trust.verify_and_consume_grant(
            approved_req.grant,
            block_action,
            trace_id="trace-milestone-001",
            now=t0 + timedelta(seconds=25),
        )
        assert authorized.action.tool_id == "firewall.apply_block_rule"

        # Replay of approved grant is blocked!
        with pytest.raises(GrantReplayError):
            await trust.verify_and_consume_grant(
                approved_req.grant,
                block_action,
                trace_id="trace-milestone-001",
                now=t0 + timedelta(seconds=26),
            )

        # 8. Verify 100% tamper-evident hash chain across all persisted SQLite audit rows
        verifier = AuditVerifier(trust.audit_ledger)
        audit_check = await verifier.verify_chain(raise_on_tamper=True)
        assert audit_check.valid is True
        assert audit_check.checked_count >= 10

        records = await trust.audit_ledger.list_all_ordered()
        recorded_types = {r.event_type for r in records}
        assert AuditEventType.POLICY_EVALUATED in recorded_types
        assert AuditEventType.RISK_SCORED in recorded_types
        assert AuditEventType.GRANT_MINTED in recorded_types
        assert AuditEventType.GRANT_CONSUMED in recorded_types
        assert AuditEventType.APPROVAL_REQUESTED in recorded_types
        assert AuditEventType.APPROVAL_DECIDED in recorded_types
        assert AuditEventType.ACTION_DENIED in recorded_types
        assert AuditEventType.POLICY_VIOLATION_ATTEMPT in recorded_types

        # 9. Verify OpenTelemetry spans emitted for TrustEngine and AgentRunner
        span_names = [s.name for s in core.telemetry.finished_spans()]
        assert "trust_engine.authorize_action" in span_names
        assert "agent.run.network_security" in span_names
    finally:
        await core.stop()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_trust_engine_stage_gates_identity_validation_risk_deny_and_opa_fail_closed() -> None:
    """Verify every TrustEngine decision branch: identity, policy, validation, risk DENY, OPA."""
    t0 = datetime(2026, 12, 26, 16, 0, tzinfo=UTC)
    inv_id: UUID = uuid4()
    trust = TrustEngine(asset_inventory=_seed_assets())

    assert strictest_decision("allow", "require_approval") == "require_approval"
    assert strictest_decision("require_validation", "deny") == "deny"
    with pytest.raises(ValueError, match="at least one outcome"):
        strictest_decision()

    # 1. Invalid/forged JWT rejected at Stage 1 (identity)
    read_action = ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:specialist:network_security",
        tool_id="network.flow.read",
        mode="read_only",
        target_resource="host:lab-web-01",
        environment="lab",
        blast_radius=BlastRadiusMetadata(
            scope_type="single_ip",
            estimated_affected_assets=1,
            reversible=True,
        ),
        justification="Read flows",
    )
    bad_jwt_res = await trust.authorize_action(
        agent_token="not.a.valid.jwt",
        action=read_action,
        now=t0,
    )
    assert bad_jwt_res.is_denied and bad_jwt_res.stage == "identity"

    # 2. Subject mismatch (Agent A tries to submit ProposedAction claiming proposed_by=Agent B)
    other_token, _ = trust.identity_service.issue_token(
        agent_id="agent:specialist:soc_analyst",
        agent_category="specialist",
        investigation_id=inv_id,
        task_id="task-spoof",
        scopes=("network.flow.read",),
        now=t0,
    )
    spoof_res = await trust.authorize_action(
        agent_token=other_token,
        action=read_action,
        now=t0,
    )
    assert spoof_res.is_denied and spoof_res.stage == "identity"

    # 3. Policy deny at Stage 3 (agent lacks required role permission)
    net_token, _ = trust.identity_service.issue_token(
        agent_id="agent:specialist:network_security",
        agent_category="specialist",
        investigation_id=inv_id,
        task_id="task-net",
        scopes=("endpoint.host.isolate", "network.flow.read"),
        resource_scope=("host:stg-app-01", "host:lab-web-01"),
        now=t0,
    )
    unpermitted_action = ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:specialist:network_security",
        tool_id="endpoint.host.isolate",
        mode="privileged_write",
        target_resource="host:stg-app-01",
        environment="staging",
        blast_radius=BlastRadiusMetadata(
            scope_type="single_host",
            estimated_affected_assets=1,
            reversible=True,
        ),
        rollback_hint="Unisolate host",
        justification="Cross-role tool invocation attempt",
    )
    pol_deny = await trust.authorize_action(
        agent_token=net_token,
        action=unpermitted_action,
        context=AuthorizationContext(task_type="containment"),
        now=t0,
    )
    assert pol_deny.is_denied and pol_deny.stage == "policy"

    # 4. REQUIRE_VALIDATION band (R in 40..59): blocked without validation, granted once passed
    val_action = ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:specialist:network_security",
        tool_id="network.flow.read",
        mode="read_only",
        target_resource="host:stg-app-01",
        environment="staging",
        parameters={"target_cidr": "0.0.0.0/0"},  # raises B to 90 -> R in 40..59
        blast_radius=BlastRadiusMetadata(
            scope_type="subnet",
            estimated_affected_assets=4,
            reversible=True,
            sla_impact_risk="high",
        ),
        justification="Broad subnet scan requiring secondary validation",
    )
    val_ctx_fail = AuthorizationContext(
        task_type="investigation",
        validation_passed=False,
        risk_context=RiskScoringContext(
            verified_evidence_confidence=0.40,
            corroboration_count=0,
            incident_severity="high",
        ),
    )
    need_val = await trust.authorize_action(
        agent_token=net_token,
        action=val_action,
        context=val_ctx_fail,
        now=t0,
    )
    assert need_val.requires_validation is True
    assert need_val.stage == "validation"
    assert need_val.grant is None

    val_ctx_pass = val_ctx_fail.model_copy(update={"validation_passed": True})
    after_val = await trust.authorize_action(
        agent_token=net_token,
        action=val_action,
        context=val_ctx_pass,
        now=t0,
    )
    assert after_val.is_authorized is True
    assert after_val.outcome == "allow_enhanced_log"
    assert after_val.grant is not None

    # 5. Risk band DENY (R >= 80) overrides policy require_approval
    fw_token, _ = trust.identity_service.issue_token(
        agent_id="agent:execution:firewall_response",
        agent_category="execution",
        investigation_id=inv_id,
        task_id="task-risk-deny",
        scopes=("firewall.apply_block_rule",),
        resource_scope=("device:fw-prod-01",),
        now=t0,
    )
    extreme_risk_action = ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:execution:firewall_response",
        tool_id="firewall.apply_block_rule",
        mode="privileged_write",
        target_resource="device:fw-prod-01",
        environment="prod",
        blast_radius=BlastRadiusMetadata(
            scope_type="global",
            estimated_affected_assets=25,
            reversible=False,
            sla_impact_risk="critical",
        ),
        rollback_hint="Restore backup firewall policy",
        justification="Extreme risk test",
    )
    risk_deny = await trust.authorize_action(
        agent_token=fw_token,
        action=extreme_risk_action,
        context=AuthorizationContext(
            task_type="containment",
            risk_context=RiskScoringContext(
                verified_evidence_confidence=0.10,
                corroboration_count=0,
                dependent_asset_count=10,
                incident_severity="critical",
                recent_policy_violations=2,
            ),
        ),
        now=t0,
    )
    assert risk_deny.is_denied and risk_deny.stage == "risk"
    assert risk_deny.risk_assessment is not None
    assert risk_deny.risk_assessment.composite_score >= 80.0

    # 6. OPA fail-closed timeout inside TrustEngine resolves to DENY at Stage 3
    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("OPA unreachable")

    opa_trust = TrustEngine(
        policy_engine=OpaPolicyClient(
            opa_url="http://opa.internal:8181",
            transport=httpx.MockTransport(_timeout_handler),
        ),
        asset_inventory=_seed_assets(),
    )
    tok, _ = opa_trust.identity_service.issue_token(
        agent_id="agent:specialist:network_security",
        agent_category="specialist",
        investigation_id=inv_id,
        task_id="task-opa-timeout",
        scopes=("network.flow.read",),
        now=t0,
    )
    opa_deny = await opa_trust.authorize_action(
        agent_token=tok,
        action=read_action,
        now=t0,
    )
    assert opa_deny.is_denied and opa_deny.stage == "policy"
    assert opa_deny.policy_decision is not None
    assert opa_deny.policy_decision.source == "fail_closed"
