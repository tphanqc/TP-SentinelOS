"""Policy-enforced MCP Security Gateway unifying Auth, TrustEngine, Inspection, DLP, and Audit.

Executes the full 7-stage MCP Security Gateway pipeline (§4.4, Spec 04 §2):
1. Scoped Ed25519 identity, strict `aud=mcp:<server_id>`, and `act` delegation validation
2. Server trust, TLS certificate fingerprint, circuit-breaker, and runtime schema rug-pull check
3. Outbound JSON Schema & injection/traversal/SSRF argument inspection
4. Mandatory `TrustEngine.authorize_action()` (OPA/Rego + 5D Risk + single-use ExecutionGrant)
5. Isolated MCP transport dispatch with bounded timeout and response size limits
6. Inbound Secret/PII DLP scrubbing + PromptInjectionGuard data-only boundary wrapping
7. Content-addressed `EvidenceStore` capture + hash-chained `AuditLedger` + OpenTelemetry span
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from opentelemetry import trace
from pydantic import BaseModel, ConfigDict, Field

from core.configuration.telemetry import TelemetryRuntime
from core.schemas.actions import (
    ActionEnvironment,
    BlastRadiusMetadata,
    ExecutionGrant,
    ProposedAction,
)
from core.storage.evidence_store import EvidenceStore
from integrations.mcp.auth import MCPAuthError, MCPAuthValidator
from integrations.mcp.client import (
    MCPCapabilityDiscoveryService,
    MCPDiscoveryReport,
    MCPTransport,
    MCPTransportError,
)
from integrations.mcp.dlp import DLPInspectionResult, SecretAndPIIDetector
from integrations.mcp.injection_guard import (
    PromptInjectionGuard,
    PromptInjectionInspectionResult,
)
from integrations.mcp.inspector import MCPArgumentInspector, OutboundInspectionResult
from integrations.mcp.registry import (
    MCPSchemaRugPullError,
    MCPServerRegistration,
    MCPServerRegistry,
    MCPTrustViolationError,
)
from security.approval.models import GrantVerificationError
from security.audit.ledger import AuditEventType, AuditLedger
from security.risk_engine.dimensions import RiskScoringContext
from security.trust_engine.decisions import AuthorizationContext, TrustDecision
from security.trust_engine.gateway import TrustEngine

MCPGatewayCallStatus = Literal[
    "succeeded",
    "approval_required",
    "validation_required",
    "denied",
    "blocked_argument",
    "blocked_rug_pull",
    "transport_error",
]


class MCPToolCallRequest(BaseModel):
    """Structured agent request to invoke an allowlisted tool on a registered MCP server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=64)
    mcp_tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    investigation_id: UUID
    target_resource: str = Field(min_length=1, max_length=256)
    environment: ActionEnvironment = "lab"
    task_type: str = Field(default="investigation", min_length=1, max_length=64)
    justification: str = Field(min_length=1, max_length=2048)
    rollback_hint: str = Field(default="", max_length=1024)
    risk_context: RiskScoringContext = Field(default_factory=RiskScoringContext)
    validation_passed: bool = False
    trace_id: str = Field(default="unknown", min_length=1, max_length=64)
    timeout_seconds: float | None = Field(default=None, gt=0.0, le=30.0)


class MCPGatewayResult(BaseModel):
    """Comprehensive auditable outcome of an `MCPSecurityGateway.call_tool()` invocation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: MCPGatewayCallStatus
    server_id: str
    mcp_tool_name: str
    mapped_scope: str | None = None
    agent_id: str | None = None
    trust_decision: TrustDecision | None = None
    outbound_inspection: OutboundInspectionResult | None = None
    dlp_result: DLPInspectionResult | None = None
    injection_result: PromptInjectionInspectionResult | None = None
    sanitized_content: Any = None
    wrapped_for_llm: str | None = None
    raw_evidence_digest: str | None = None
    sanitized_evidence_digest: str | None = None
    approval_id: UUID | None = None
    reasons: tuple[str, ...] = ()
    duration_ms: float = Field(default=0.0, ge=0.0)


class MCPSecurityGateway:
    """Single mandatory security boundary mediating all agent-to-MCP tool invocations."""

    def __init__(
        self,
        *,
        trust_engine: TrustEngine,
        registry: MCPServerRegistry | None = None,
        argument_inspector: MCPArgumentInspector | None = None,
        injection_guard: PromptInjectionGuard | None = None,
        dlp_detector: SecretAndPIIDetector | None = None,
        evidence_store: EvidenceStore | None = None,
        audit_ledger: AuditLedger | None = None,
        telemetry: TelemetryRuntime | None = None,
        circuit_breaker_threshold: int = 3,
        circuit_breaker_cooldown_seconds: float = 60.0,
    ) -> None:
        self._trust_engine = trust_engine
        self._audit_ledger = audit_ledger or trust_engine.audit_ledger
        self._registry = registry or MCPServerRegistry(audit_ledger=self._audit_ledger)
        self._discovery = MCPCapabilityDiscoveryService(self._registry)
        self._auth = MCPAuthValidator(
            identity_service=trust_engine.identity_service,
            registry=self._registry,
            audit_ledger=self._audit_ledger,
        )
        self._inspector = argument_inspector or MCPArgumentInspector()
        self._injection_guard = injection_guard or PromptInjectionGuard()
        self._dlp = dlp_detector or SecretAndPIIDetector()
        self._evidence_store = evidence_store or EvidenceStore()
        self._telemetry = telemetry
        self._tracer = (
            telemetry.get_tracer("integrations.mcp.gateway")
            if telemetry is not None
            else trace.get_tracer("integrations.mcp.gateway")
        )
        self._transports: dict[str, MCPTransport] = {}
        self._cb_threshold = max(1, circuit_breaker_threshold)
        self._cb_cooldown = timedelta(seconds=max(1.0, circuit_breaker_cooldown_seconds))
        self._failure_counts: dict[str, int] = {}
        self._circuit_open_until: dict[str, datetime] = {}

    @property
    def registry(self) -> MCPServerRegistry:
        return self._registry

    @property
    def evidence_store(self) -> EvidenceStore:
        return self._evidence_store

    async def onboard_server(
        self,
        registration: MCPServerRegistration,
        transport: MCPTransport,
        *,
        trace_id: str = "unknown",
    ) -> MCPDiscoveryReport:
        """Register an MCP server, attach its transport, verify TLS pin, and pin tool schemas."""
        self._registry.register_server(registration)
        self._transports[registration.server_id] = transport
        return await self._discovery.discover_and_pin(
            registration.server_id,
            transport,
            trace_id=trace_id,
        )

    def _is_circuit_open(self, server_id: str, now: datetime) -> bool:
        open_until = self._circuit_open_until.get(server_id)
        if open_until is None:
            return False
        if now >= open_until:
            self._circuit_open_until.pop(server_id, None)
            self._failure_counts[server_id] = 0
            return False
        return True

    def _record_transport_failure(self, server_id: str, now: datetime) -> None:
        count = self._failure_counts.get(server_id, 0) + 1
        self._failure_counts[server_id] = count
        if count >= self._cb_threshold:
            self._circuit_open_until[server_id] = now + self._cb_cooldown

    def _record_transport_success(self, server_id: str) -> None:
        self._failure_counts[server_id] = 0
        self._circuit_open_until.pop(server_id, None)

    async def call_tool(
        self,
        *,
        agent_token: str,
        request: MCPToolCallRequest,
        approved_grant: ExecutionGrant | None = None,
        now: datetime | None = None,
    ) -> MCPGatewayResult:
        """Execute a fully governed MCP tool invocation with end-to-end inspection and audit."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        start = time.perf_counter()
        server_id = request.server_id.strip().lower()

        with self._tracer.start_as_current_span("mcp.gateway.call_tool") as span:
            span.set_attribute("mcp.server_id", server_id)
            span.set_attribute("mcp.tool_name", request.mcp_tool_name)
            span.set_attribute("sentinel.investigation_id", str(request.investigation_id))

            # Stage 1: Verify Ed25519 JWT, strict `aud=mcp:<server_id>`, scope, and `act` chain
            try:
                auth_ctx = await self._auth.validate_tool_access(
                    agent_token=agent_token,
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    expected_investigation_id=request.investigation_id,
                    trace_id=request.trace_id,
                    now=ts,
                )
            except MCPAuthError as exc:
                span.set_attribute("mcp.status", "denied")
                return MCPGatewayResult(
                    status="denied",
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    reasons=(str(exc),),
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            span.set_attribute("sentinel.agent_id", auth_ctx.agent_id)
            span.set_attribute("mcp.mapped_scope", auth_ctx.mapped_scope)
            span.set_attribute("mcp.delegation_depth", auth_ctx.delegation_depth)

            # Check transport & circuit breaker
            transport = self._transports.get(server_id)
            server = self._registry.require_enabled_server(server_id)
            if transport is None:
                reason = f"No MCP transport attached for server '{server_id}'"
                span.set_attribute("mcp.status", "transport_error")
                return MCPGatewayResult(
                    status="transport_error",
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    mapped_scope=auth_ctx.mapped_scope,
                    agent_id=auth_ctx.agent_id,
                    reasons=(reason,),
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            if self._is_circuit_open(server_id, ts):
                reason = f"Circuit breaker open for misbehaving MCP server '{server_id}'"
                span.set_attribute("mcp.status", "transport_error")
                return MCPGatewayResult(
                    status="transport_error",
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    mapped_scope=auth_ctx.mapped_scope,
                    agent_id=auth_ctx.agent_id,
                    reasons=(reason,),
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            # Stage 2: Re-verify TLS fingerprint & pinned tool schema hash (block rug-pulls)
            try:
                pinned_tool = await self._discovery.verify_before_call(
                    server_id,
                    request.mcp_tool_name,
                    transport,
                    trace_id=request.trace_id,
                )
            except MCPSchemaRugPullError as exc:
                span.set_attribute("mcp.status", "blocked_rug_pull")
                return MCPGatewayResult(
                    status="blocked_rug_pull",
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    mapped_scope=auth_ctx.mapped_scope,
                    agent_id=auth_ctx.agent_id,
                    reasons=(str(exc),),
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )
            except (MCPTrustViolationError, MCPTransportError) as exc:
                status: MCPGatewayCallStatus = (
                    "transport_error" if isinstance(exc, MCPTransportError) else "denied"
                )
                if isinstance(exc, MCPTransportError):
                    self._record_transport_failure(server_id, ts)
                span.set_attribute("mcp.status", status)
                return MCPGatewayResult(
                    status=status,
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    mapped_scope=auth_ctx.mapped_scope,
                    agent_id=auth_ctx.agent_id,
                    reasons=(str(exc),),
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            # Stage 3: Outbound argument & JSON Schema inspection
            outbound = self._inspector.inspect(pinned_tool.descriptor, request.arguments)
            if not outbound.allowed:
                reasons = tuple(
                    f"{v.field_path} [{v.rule_id}]: {v.message}" for v in outbound.violations
                )
                await self._audit_ledger.append(
                    event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
                    actor=auth_ctx.agent_id,
                    trace_id=request.trace_id,
                    decision="deny",
                    investigation_id=request.investigation_id,
                    details={
                        "action": "mcp.outbound_inspect",
                        "server_id": server_id,
                        "mcp_tool_name": request.mcp_tool_name,
                        "violations": [v.model_dump() for v in outbound.violations],
                    },
                    created_at=ts,
                )
                span.set_attribute("mcp.status", "blocked_argument")
                return MCPGatewayResult(
                    status="blocked_argument",
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    mapped_scope=auth_ctx.mapped_scope,
                    agent_id=auth_ctx.agent_id,
                    outbound_inspection=outbound,
                    reasons=reasons,
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            # Stage 4: Mandatory TrustEngine policy + 5D risk authorization + grant consumption
            proposed = ProposedAction(
                investigation_id=request.investigation_id,
                proposed_by=auth_ctx.agent_id,
                tool_id=pinned_tool.mapped_scope,
                mode=pinned_tool.execution_mode,
                target_resource=request.target_resource,
                environment=request.environment,
                parameters=outbound.sanitized_arguments,
                blast_radius=BlastRadiusMetadata(
                    scope_type="single_ip"
                    if pinned_tool.execution_mode == "read_only"
                    else "service",
                    estimated_affected_assets=1,
                    reversible=not pinned_tool.descriptor.destructive_hint,
                    sla_impact_risk="low"
                    if pinned_tool.execution_mode == "read_only"
                    else "medium",
                ),
                rollback_hint=(
                    request.rollback_hint
                    if request.rollback_hint
                    else (
                        f"Revert MCP action {server_id}:{request.mcp_tool_name}"
                        if pinned_tool.execution_mode == "privileged_write"
                        else ""
                    )
                ),
                justification=request.justification,
            )

            trust_decision: TrustDecision | None = None
            grant_to_consume: ExecutionGrant | None = approved_grant

            if grant_to_consume is None:
                trust_decision = await self._trust_engine.authorize_action(
                    agent_token=agent_token,
                    action=proposed,
                    context=AuthorizationContext(
                        task_type=request.task_type,
                        expected_audience=server.expected_audience,
                        risk_context=request.risk_context,
                        validation_passed=request.validation_passed,
                        evidence_summary=request.justification,
                        trace_id=request.trace_id,
                    ),
                    now=ts,
                )
                if trust_decision.is_denied:
                    span.set_attribute("mcp.status", "denied")
                    return MCPGatewayResult(
                        status="denied",
                        server_id=server_id,
                        mcp_tool_name=request.mcp_tool_name,
                        mapped_scope=auth_ctx.mapped_scope,
                        agent_id=auth_ctx.agent_id,
                        trust_decision=trust_decision,
                        outbound_inspection=outbound,
                        reasons=trust_decision.reasons,
                        duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                    )
                if trust_decision.requires_approval and trust_decision.approval_request is not None:
                    span.set_attribute("mcp.status", "approval_required")
                    return MCPGatewayResult(
                        status="approval_required",
                        server_id=server_id,
                        mcp_tool_name=request.mcp_tool_name,
                        mapped_scope=auth_ctx.mapped_scope,
                        agent_id=auth_ctx.agent_id,
                        trust_decision=trust_decision,
                        outbound_inspection=outbound,
                        approval_id=trust_decision.approval_request.approval_id,
                        reasons=trust_decision.reasons,
                        duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                    )
                if trust_decision.requires_validation:
                    span.set_attribute("mcp.status", "validation_required")
                    return MCPGatewayResult(
                        status="validation_required",
                        server_id=server_id,
                        mcp_tool_name=request.mcp_tool_name,
                        mapped_scope=auth_ctx.mapped_scope,
                        agent_id=auth_ctx.agent_id,
                        trust_decision=trust_decision,
                        outbound_inspection=outbound,
                        reasons=trust_decision.reasons,
                        duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                    )
                grant_to_consume = trust_decision.grant

            assert grant_to_consume is not None
            try:
                await self._trust_engine.verify_and_consume_grant(
                    grant_to_consume,
                    proposed,
                    trace_id=request.trace_id,
                    now=ts,
                )
            except GrantVerificationError as exc:
                span.set_attribute("mcp.status", "denied")
                return MCPGatewayResult(
                    status="denied",
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    mapped_scope=auth_ctx.mapped_scope,
                    agent_id=auth_ctx.agent_id,
                    trust_decision=trust_decision,
                    outbound_inspection=outbound,
                    reasons=(str(exc),),
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            # Stage 5: Isolated MCP transport dispatch
            await self._audit_ledger.append(
                event_type=AuditEventType.EXECUTION_STARTED,
                actor=auth_ctx.agent_id,
                trace_id=request.trace_id,
                decision="allow",
                investigation_id=request.investigation_id,
                details={
                    "server_id": server_id,
                    "mcp_tool_name": request.mcp_tool_name,
                    "mapped_scope": auth_ctx.mapped_scope,
                    "grant_id": str(grant_to_consume.grant_id),
                },
                created_at=ts,
            )

            effective_timeout = (
                min(request.timeout_seconds, server.timeout_seconds)
                if request.timeout_seconds is not None
                else server.timeout_seconds
            )
            try:
                raw_response = await transport.call_tool(
                    request.mcp_tool_name,
                    outbound.sanitized_arguments,
                    timeout_seconds=effective_timeout,
                )
                self._record_transport_success(server_id)
            except MCPTransportError as exc:
                self._record_transport_failure(server_id, ts)
                await self._audit_ledger.append(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=auth_ctx.agent_id,
                    trace_id=request.trace_id,
                    decision="error",
                    investigation_id=request.investigation_id,
                    details={
                        "server_id": server_id,
                        "mcp_tool_name": request.mcp_tool_name,
                        "error": str(exc),
                    },
                    created_at=ts,
                )
                span.set_attribute("mcp.status", "transport_error")
                return MCPGatewayResult(
                    status="transport_error",
                    server_id=server_id,
                    mcp_tool_name=request.mcp_tool_name,
                    mapped_scope=auth_ctx.mapped_scope,
                    agent_id=auth_ctx.agent_id,
                    trust_decision=trust_decision,
                    outbound_inspection=outbound,
                    reasons=(str(exc),),
                    duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            # Stage 6: Inbound DLP scrubbing + PromptInjectionGuard data-only framing
            dlp_result = self._dlp.inspect_and_scrub(raw_response.content)
            injection_result = self._injection_guard.inspect_and_wrap(
                dlp_result.sanitized_content,
                server_id=server_id,
                tool_name=request.mcp_tool_name,
                trust_tier=server.trust_tier,
            )

            # Stage 7: Content-addressed EvidenceStore capture + chained AuditLedger + OTel span
            sanitized_bytes = json.dumps(
                injection_result.sanitized_content, sort_keys=True, default=str
            ).encode("utf-8")
            sanitized_evidence = self._evidence_store.put(
                sanitized_bytes,
                investigation_id=request.investigation_id,
                source_tool=f"mcp:{server_id}:{request.mcp_tool_name}",
                collected_by=auth_ctx.agent_id,
                content_type="application/json",
                classification="internal",
                collected_at=ts,
            )

            raw_bytes = json.dumps(
                raw_response.content, sort_keys=True, default=str
            ).encode("utf-8")
            if raw_bytes != sanitized_bytes:
                raw_evidence = self._evidence_store.put(
                    raw_bytes,
                    investigation_id=request.investigation_id,
                    source_tool=f"mcp:{server_id}:{request.mcp_tool_name}:raw",
                    collected_by=auth_ctx.agent_id,
                    content_type="application/json",
                    classification="restricted" if dlp_result.secrets_detected else "confidential",
                    collected_at=ts,
                )
            else:
                raw_evidence = sanitized_evidence

            if injection_result.injection_detected or dlp_result.secrets_detected:
                await self._audit_ledger.append(
                    event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
                    actor=f"mcp:{server_id}",
                    trace_id=request.trace_id,
                    decision="sanitized",
                    investigation_id=request.investigation_id,
                    details={
                        "server_id": server_id,
                        "mcp_tool_name": request.mcp_tool_name,
                        "injection_detected": injection_result.injection_detected,
                        "injection_risk_level": injection_result.risk_level,
                        "injection_categories": sorted(
                            {f.category for f in injection_result.findings}
                        ),
                        "secrets_detected": dlp_result.secrets_detected,
                        "pii_detected": dlp_result.pii_detected,
                        "dlp_redaction_counts": dlp_result.redaction_counts,
                    },
                    created_at=ts,
                )

            await self._audit_ledger.append(
                event_type=AuditEventType.EXECUTION_COMPLETED,
                actor=auth_ctx.agent_id,
                trace_id=request.trace_id,
                decision="allow",
                investigation_id=request.investigation_id,
                details={
                    "server_id": server_id,
                    "mcp_tool_name": request.mcp_tool_name,
                    "mapped_scope": auth_ctx.mapped_scope,
                    "grant_id": str(grant_to_consume.grant_id),
                    "raw_evidence_digest": raw_evidence.digest,
                    "sanitized_evidence_digest": sanitized_evidence.digest,
                    "injection_detected": injection_result.injection_detected,
                    "secrets_scrubbed": dlp_result.secrets_detected,
                },
                created_at=ts,
            )

            span.set_attribute("mcp.status", "succeeded")
            span.set_attribute("mcp.injection_detected", injection_result.injection_detected)
            span.set_attribute("mcp.secrets_scrubbed", dlp_result.secrets_detected)
            span.set_attribute("mcp.evidence_digest", sanitized_evidence.digest)

            return MCPGatewayResult(
                status="succeeded",
                server_id=server_id,
                mcp_tool_name=request.mcp_tool_name,
                mapped_scope=auth_ctx.mapped_scope,
                agent_id=auth_ctx.agent_id,
                trust_decision=trust_decision,
                outbound_inspection=outbound,
                dlp_result=dlp_result,
                injection_result=injection_result,
                sanitized_content=injection_result.sanitized_content,
                wrapped_for_llm=injection_result.wrapped_for_llm,
                raw_evidence_digest=raw_evidence.digest,
                sanitized_evidence_digest=sanitized_evidence.digest,
                reasons=("MCP tool call authorized, inspected, and archived",),
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
