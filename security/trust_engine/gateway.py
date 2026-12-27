"""Unified AgentTrust authorization gateway combining Identity, Policy, Risk, Approval, and Audit.

Executes seven mandatory, non-skippable deterministic stages in strict order:
1. Verify Ed25519 agent JWT (sig, expiry, revocation, audience, investigation, `act` narrowing)
2. Check hard-coded non-overridable `PROHIBITED_ACTIONS` denylist
3. Evaluate OPA/Rego (or deterministic local Rego-equivalent) Policy Engine (fail-closed)
4. Compute deterministic 5-dimension Risk Score `R = 0.30I + 0.25B + 0.20S + 0.15U + 0.10C`
5. Merge strictest requirement: `max(policy_decision, risk_band)`
6. Mint single-use Ed25519 `ExecutionGrant`, create `ApprovalRequest`, require validation, or `DENY`
7. Record tamper-evident hash-chained `AuditEvent`(s) + OpenTelemetry span
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from opentelemetry import trace

from core.configuration.telemetry import TelemetryRuntime
from core.schemas.actions import AuthorizedAction, ExecutionGrant, ProposedAction
from core.storage.asset_inventory import DEFAULT_UNKNOWN_ASSET_CRITICALITY, AssetInventory
from security.approval.service import ApprovalService
from security.audit.ledger import AuditEventType, AuditLedger
from security.identity.keys import Ed25519KeyManager
from security.identity.service import AgentIdentityService
from security.identity.tokens import TokenValidationError
from security.policy_engine.local_evaluator import LocalPolicyEvaluator, PolicyInput
from security.policy_engine.opa_client import PolicyEngine
from security.risk_engine.calculator import RiskEngine
from security.risk_engine.prohibited import check_prohibited_action
from security.trust_engine.decisions import (
    AuthorizationContext,
    TrustDecision,
    strictest_decision,
)


class TrustEngine:
    """Single mandatory deterministic governance chokepoint for all privileged tool calls."""

    def __init__(
        self,
        *,
        key_manager: Ed25519KeyManager | None = None,
        identity_service: AgentIdentityService | None = None,
        policy_engine: PolicyEngine | None = None,
        risk_engine: RiskEngine | None = None,
        approval_service: ApprovalService | None = None,
        audit_ledger: AuditLedger | None = None,
        asset_inventory: AssetInventory | None = None,
        telemetry: TelemetryRuntime | None = None,
    ) -> None:
        self._key_manager = key_manager or Ed25519KeyManager()
        self._audit_ledger = audit_ledger or AuditLedger()
        self._identity_service = identity_service or AgentIdentityService(
            key_manager=self._key_manager
        )
        self._policy_engine: PolicyEngine = policy_engine or LocalPolicyEvaluator()
        self._risk_engine = risk_engine or RiskEngine(asset_inventory=asset_inventory)
        self._approval_service = approval_service or ApprovalService(
            key_manager=self._key_manager,
            audit_ledger=self._audit_ledger,
        )
        self._telemetry = telemetry
        self._tracer = (
            telemetry.get_tracer("security.trust_engine")
            if telemetry is not None
            else trace.get_tracer("security.trust_engine")
        )

    @property
    def identity_service(self) -> AgentIdentityService:
        return self._identity_service

    @property
    def policy_engine(self) -> PolicyEngine:
        return self._policy_engine

    @property
    def risk_engine(self) -> RiskEngine:
        return self._risk_engine

    @property
    def approval_service(self) -> ApprovalService:
        return self._approval_service

    @property
    def audit_ledger(self) -> AuditLedger:
        return self._audit_ledger

    async def authorize_action(
        self,
        *,
        agent_token: str,
        action: ProposedAction,
        context: AuthorizationContext | None = None,
        now: datetime | None = None,
    ) -> TrustDecision:
        """Evaluate a `ProposedAction` through all seven mandatory AgentTrust stages."""
        ctx = context or AuthorizationContext()
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        audit_ids: list[str] = []

        with self._tracer.start_as_current_span("trust_engine.authorize_action") as span:
            span.set_attribute("sentinel.tool_id", action.tool_id)
            span.set_attribute("sentinel.target_resource", action.target_resource)
            span.set_attribute("sentinel.investigation_id", str(action.investigation_id))
            span.set_attribute("sentinel.task_type", ctx.task_type)

            # Stage 1: Verify cryptographic agent identity, audience, and investigation binding
            try:
                claims = self._identity_service.verify_token(
                    agent_token,
                    expected_audience=ctx.expected_audience,
                    expected_investigation_id=action.investigation_id,
                    now=ts,
                )
            except TokenValidationError as exc:
                reason = f"Agent identity verification failed: {exc}"
                rec = await self._audit_ledger.append(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=action.proposed_by,
                    trace_id=ctx.trace_id,
                    decision="deny",
                    investigation_id=action.investigation_id,
                    details={
                        "stage": "identity",
                        "tool_id": action.tool_id,
                        "target_resource": action.target_resource,
                        "reason": reason,
                    },
                    created_at=ts,
                )
                audit_ids.append(rec.event_id)
                span.set_attribute("sentinel.decision", "deny")
                span.set_attribute("sentinel.stage", "identity")
                return TrustDecision(
                    outcome="deny",
                    stage="identity",
                    investigation_id=action.investigation_id,
                    agent_id=action.proposed_by,
                    tool_id=action.tool_id,
                    target_resource=action.target_resource,
                    reasons=(reason,),
                    audit_event_ids=tuple(audit_ids),
                    decided_at=ts,
                )

            span.set_attribute("sentinel.agent_id", claims.sub)
            if claims.sub != action.proposed_by:
                reason = (
                    f"Token subject '{claims.sub}' does not match ProposedAction "
                    f"proposed_by '{action.proposed_by}'"
                )
                rec = await self._audit_ledger.append(
                    event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
                    actor=claims.sub,
                    trace_id=ctx.trace_id,
                    decision="deny",
                    investigation_id=action.investigation_id,
                    details={
                        "stage": "identity",
                        "tool_id": action.tool_id,
                        "claimed_proposed_by": action.proposed_by,
                        "reason": reason,
                    },
                    created_at=ts,
                )
                audit_ids.append(rec.event_id)
                span.set_attribute("sentinel.decision", "deny")
                span.set_attribute("sentinel.stage", "identity")
                return TrustDecision(
                    outcome="deny",
                    stage="identity",
                    investigation_id=action.investigation_id,
                    agent_id=claims.sub,
                    tool_id=action.tool_id,
                    target_resource=action.target_resource,
                    reasons=(reason,),
                    audit_event_ids=tuple(audit_ids),
                    decided_at=ts,
                )

            # Stage 2: Check non-overridable PROHIBITED_ACTIONS denylist
            prohibited_check = check_prohibited_action(action)
            if prohibited_check.prohibited:
                rec = await self._audit_ledger.append(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=claims.sub,
                    trace_id=ctx.trace_id,
                    decision="deny",
                    investigation_id=action.investigation_id,
                    details={
                        "stage": "prohibited",
                        "tool_id": action.tool_id,
                        "matched_rule": prohibited_check.matched_rule,
                        "reason": prohibited_check.reason,
                    },
                    created_at=ts,
                )
                audit_ids.append(rec.event_id)
                span.set_attribute("sentinel.decision", "deny")
                span.set_attribute("sentinel.stage", "prohibited")
                return TrustDecision(
                    outcome="deny",
                    stage="prohibited",
                    investigation_id=action.investigation_id,
                    agent_id=claims.sub,
                    tool_id=action.tool_id,
                    target_resource=action.target_resource,
                    reasons=(prohibited_check.reason,),
                    audit_event_ids=tuple(audit_ids),
                    decided_at=ts,
                )

            # Stage 3: Evaluate OPA / deterministic policy engine (fail-closed)
            asset_criticality = (
                self._risk_engine.asset_inventory.lookup_criticality(action.target_resource)
                if self._risk_engine.asset_inventory is not None
                else DEFAULT_UNKNOWN_ASSET_CRITICALITY
            )
            policy_input = PolicyInput.from_claims_and_action(
                claims,
                action,
                task_type=ctx.task_type,
                asset_criticality=asset_criticality,
            )
            policy_decision = await self._policy_engine.evaluate(policy_input)
            pol_rec = await self._audit_ledger.append(
                event_type=AuditEventType.POLICY_EVALUATED,
                actor=claims.sub,
                trace_id=ctx.trace_id,
                decision=policy_decision.effect,
                investigation_id=action.investigation_id,
                details={
                    "tool_id": action.tool_id,
                    "target_resource": action.target_resource,
                    "policy_source": policy_decision.source,
                    "matched_rules": list(policy_decision.matched_rules),
                },
                created_at=ts,
            )
            audit_ids.append(pol_rec.event_id)

            if policy_decision.effect == "deny":
                deny_rec = await self._audit_ledger.append(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=claims.sub,
                    trace_id=ctx.trace_id,
                    decision="deny",
                    investigation_id=action.investigation_id,
                    details={
                        "stage": "policy",
                        "tool_id": action.tool_id,
                        "reasons": list(policy_decision.reasons),
                    },
                    created_at=ts,
                )
                audit_ids.append(deny_rec.event_id)
                span.set_attribute("sentinel.decision", "deny")
                span.set_attribute("sentinel.stage", "policy")
                return TrustDecision(
                    outcome="deny",
                    stage="policy",
                    investigation_id=action.investigation_id,
                    agent_id=claims.sub,
                    tool_id=action.tool_id,
                    target_resource=action.target_resource,
                    reasons=policy_decision.reasons,
                    policy_decision=policy_decision,
                    audit_event_ids=tuple(audit_ids),
                    decided_at=ts,
                )

            # Stage 4: Compute deterministic 5D risk score
            risk_assessment = self._risk_engine.evaluate(action, ctx.risk_context)
            span.set_attribute("sentinel.risk_score", risk_assessment.composite_score)
            risk_rec = await self._audit_ledger.append(
                event_type=AuditEventType.RISK_SCORED,
                actor=claims.sub,
                trace_id=ctx.trace_id,
                decision=risk_assessment.decision,
                investigation_id=action.investigation_id,
                details={
                    "tool_id": action.tool_id,
                    "composite_score": risk_assessment.composite_score,
                    "band": risk_assessment.band.value,
                    "dimensions": {
                        "I": risk_assessment.impact.score,
                        "B": risk_assessment.blast_radius.score,
                        "S": risk_assessment.sensitivity.score,
                        "U": risk_assessment.uncertainty.score,
                        "C": risk_assessment.contextual_risk.score,
                    },
                },
                created_at=ts,
            )
            audit_ids.append(risk_rec.event_id)

            # Stage 5: Merge strictest requirement across policy and risk band
            combined = strictest_decision(policy_decision.effect, risk_assessment.decision)
            all_reasons = (*policy_decision.reasons, *risk_assessment.reasons)

            if combined == "deny":
                deny_rec = await self._audit_ledger.append(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=claims.sub,
                    trace_id=ctx.trace_id,
                    decision="deny",
                    investigation_id=action.investigation_id,
                    details={
                        "stage": "risk",
                        "tool_id": action.tool_id,
                        "composite_score": risk_assessment.composite_score,
                    },
                    created_at=ts,
                )
                audit_ids.append(deny_rec.event_id)
                span.set_attribute("sentinel.decision", "deny")
                span.set_attribute("sentinel.stage", "risk")
                return TrustDecision(
                    outcome="deny",
                    stage="risk",
                    investigation_id=action.investigation_id,
                    agent_id=claims.sub,
                    tool_id=action.tool_id,
                    target_resource=action.target_resource,
                    reasons=all_reasons,
                    policy_decision=policy_decision,
                    risk_assessment=risk_assessment,
                    audit_event_ids=tuple(audit_ids),
                    decided_at=ts,
                )

            if combined == "require_validation" and not ctx.validation_passed:
                val_rec = await self._audit_ledger.append(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=claims.sub,
                    trace_id=ctx.trace_id,
                    decision="require_validation",
                    investigation_id=action.investigation_id,
                    details={
                        "stage": "validation",
                        "tool_id": action.tool_id,
                        "composite_score": risk_assessment.composite_score,
                        "reason": "Digital Twin / secondary deterministic validation required",
                    },
                    created_at=ts,
                )
                audit_ids.append(val_rec.event_id)
                span.set_attribute("sentinel.decision", "require_validation")
                span.set_attribute("sentinel.stage", "validation")
                return TrustDecision(
                    outcome="require_validation",
                    stage="validation",
                    investigation_id=action.investigation_id,
                    agent_id=claims.sub,
                    tool_id=action.tool_id,
                    target_resource=action.target_resource,
                    reasons=(
                        *all_reasons,
                        "Secondary deterministic / Digital Twin validation has not yet passed",
                    ),
                    policy_decision=policy_decision,
                    risk_assessment=risk_assessment,
                    audit_event_ids=tuple(audit_ids),
                    decided_at=ts,
                )

            if combined == "require_approval":
                approval_req = await self._approval_service.create_request(
                    action=action,
                    agent_id=claims.sub,
                    risk_assessment=risk_assessment,
                    evidence_summary=ctx.evidence_summary,
                    evidence_refs=ctx.evidence_refs,
                    validation_status="passed" if ctx.validation_passed else "not_required",
                    required_approvals=ctx.required_approvals,
                    ttl_seconds=ctx.approval_ttl_seconds,
                    trace_id=ctx.trace_id,
                    now=ts,
                )
                span.set_attribute("sentinel.decision", "require_approval")
                span.set_attribute("sentinel.stage", "approval")
                span.set_attribute("sentinel.approval_id", str(approval_req.approval_id))
                return TrustDecision(
                    outcome="require_approval",
                    stage="approval",
                    investigation_id=action.investigation_id,
                    agent_id=claims.sub,
                    tool_id=action.tool_id,
                    target_resource=action.target_resource,
                    reasons=all_reasons,
                    policy_decision=policy_decision,
                    risk_assessment=risk_assessment,
                    approval_request=approval_req,
                    audit_event_ids=tuple(audit_ids),
                    decided_at=ts,
                )

            # Stage 6: Mint single-use Ed25519 ExecutionGrant
            grant_decision: Literal["allow", "allow_enhanced_log"] = (
                "allow_enhanced_log"
                if combined in {"allow_enhanced_log", "require_validation"}
                else "allow"
            )
            grant = self._approval_service.mint_execution_grant(
                action=action,
                agent_id=claims.sub,
                approved_by="policy",
                decision=grant_decision,
                ttl_seconds=ctx.grant_ttl_seconds,
                now=ts,
            )
            grant_rec = await self._audit_ledger.append(
                event_type=AuditEventType.GRANT_MINTED,
                actor="security:trust_engine",
                trace_id=ctx.trace_id,
                decision=grant_decision,
                investigation_id=action.investigation_id,
                details={
                    "grant_id": str(grant.grant_id),
                    "agent_id": claims.sub,
                    "tool_id": action.tool_id,
                    "target_resource": action.target_resource,
                    "action_digest": grant.action_digest,
                    "approved_by": "policy",
                    "expires_at": grant.expires_at.isoformat(),
                },
                created_at=ts,
            )
            audit_ids.append(grant_rec.event_id)
            span.set_attribute("sentinel.decision", grant_decision)
            span.set_attribute("sentinel.stage", "granted")
            span.set_attribute("sentinel.grant_id", str(grant.grant_id))
            return TrustDecision(
                outcome=grant_decision,
                stage="granted",
                investigation_id=action.investigation_id,
                agent_id=claims.sub,
                tool_id=action.tool_id,
                target_resource=action.target_resource,
                reasons=all_reasons,
                policy_decision=policy_decision,
                risk_assessment=risk_assessment,
                grant=grant,
                audit_event_ids=tuple(audit_ids),
                decided_at=ts,
            )

    async def verify_and_consume_grant(
        self,
        grant: ExecutionGrant,
        action: ProposedAction,
        *,
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> AuthorizedAction:
        """Verify signature, binding, TTL, and atomically consume a single-use grant."""
        return await self._approval_service.verify_and_consume_grant(
            grant,
            action,
            trace_id=trace_id,
            now=now,
        )
