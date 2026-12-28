"""OAuth 2.1 / Ed25519 agent token audience and delegation validation for MCP tool calls.

Architectural invariants (§4.4, Spec 03 §2.2):
- Strict audience pinning: a token minted for `sentinel.trust` or `mcp:other_server`
  MUST NEVER be accepted for `mcp:<server_id>`.
- Monotonic delegation narrowing (`act` claim): delegated tokens can only narrow scopes
  and resource constraints, never widen them, and are capped at `max_delegation_depth`.
- Every tool invocation requires the explicit TP-SentinelOS scope mapped to the pinned
  MCP tool in `MCPServerRegistry`, bound to the active `investigation_id`.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from integrations.mcp.registry import (
    MCPRegistryError,
    MCPServerRegistry,
    MCPTrustViolationError,
    PinnedMCPTool,
)
from security.audit.ledger import AuditEventType, AuditLedger
from security.identity.service import AgentIdentityService
from security.identity.tokens import (
    ActorClaim,
    AgentIdentityCategory,
    AgentIdentityClaims,
    TokenValidationError,
)

DEFAULT_MAX_DELEGATION_DEPTH = 3


class MCPAuthError(PermissionError):
    """Raised when an agent fails MCP audience, scope, delegation, or trust validation."""


class MCPAuthorizedContext(BaseModel):
    """Verified agent identity and pinned MCP tool context authorized to proceed."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    expected_audience: str
    mcp_tool_name: str
    mapped_scope: str
    agent_id: str
    agent_category: AgentIdentityCategory
    investigation_id: UUID
    task_id: str
    delegation_depth: int = Field(ge=0)
    claims: AgentIdentityClaims
    pinned_tool: PinnedMCPTool


def compute_delegation_depth(act: ActorClaim | None) -> int:
    """Count delegation hops in an OAuth 2.1 `act` chain (0 for direct non-delegated tokens)."""
    depth = 0
    cursor = act
    while cursor is not None:
        depth += 1
        cursor = cursor.act
    return depth


class MCPAuthValidator:
    """Validates scoped Ed25519 agent JWTs, audiences, and delegation chains for MCP calls."""

    def __init__(
        self,
        *,
        identity_service: AgentIdentityService,
        registry: MCPServerRegistry,
        audit_ledger: AuditLedger | None = None,
        max_delegation_depth: int = DEFAULT_MAX_DELEGATION_DEPTH,
    ) -> None:
        if max_delegation_depth < 0:
            msg = "max_delegation_depth cannot be negative"
            raise ValueError(msg)
        self._identity_service = identity_service
        self._registry = registry
        self._audit_ledger = audit_ledger
        self._max_delegation_depth = max_delegation_depth

    async def _audit_denial(
        self,
        *,
        actor: str,
        server_id: str,
        tool_name: str,
        investigation_id: UUID,
        trace_id: str,
        reason: str,
    ) -> None:
        if self._audit_ledger is None:
            return
        await self._audit_ledger.append(
            event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
            actor=actor,
            trace_id=trace_id,
            decision="deny",
            investigation_id=investigation_id,
            details={
                "action": "mcp.auth_validate",
                "server_id": server_id,
                "mcp_tool_name": tool_name,
                "reason": reason,
            },
        )

    async def validate_tool_access(
        self,
        *,
        agent_token: str,
        server_id: str,
        mcp_tool_name: str,
        expected_investigation_id: UUID,
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> MCPAuthorizedContext:
        """Verify server trust, pinned tool scope, strict `aud=mcp:<server_id>`, and `act` chain."""
        # 1. Confirm server is registered & enabled, and tool is allowlisted + pinned
        try:
            server = self._registry.require_enabled_server(server_id)
        except (MCPRegistryError, MCPTrustViolationError) as exc:
            await self._audit_denial(
                actor="unknown",
                server_id=server_id,
                tool_name=mcp_tool_name,
                investigation_id=expected_investigation_id,
                trace_id=trace_id,
                reason=str(exc),
            )
            raise MCPAuthError(str(exc)) from exc

        pinned_tool = server.pinned_tools.get(mcp_tool_name)
        if mcp_tool_name not in server.allowed_tools or pinned_tool is None:
            reason = (
                f"MCP tool '{mcp_tool_name}' is not allowlisted/pinned on server "
                f"'{server.server_id}'"
            )
            await self._audit_denial(
                actor="unknown",
                server_id=server.server_id,
                tool_name=mcp_tool_name,
                investigation_id=expected_investigation_id,
                trace_id=trace_id,
                reason=reason,
            )
            raise MCPAuthError(reason)

        # 2. Verify Ed25519 JWT with strict audience `mcp:<server_id>`, investigation, and scope
        expected_aud = server.expected_audience
        try:
            claims = self._identity_service.verify_token(
                agent_token,
                expected_audience=expected_aud,
                expected_investigation_id=expected_investigation_id,
                required_scopes=(pinned_tool.mapped_scope,),
                now=now,
            )
        except TokenValidationError as exc:
            reason = f"MCP token validation failed for '{expected_aud}': {exc}"
            await self._audit_denial(
                actor="unverified_token",
                server_id=server.server_id,
                tool_name=mcp_tool_name,
                investigation_id=expected_investigation_id,
                trace_id=trace_id,
                reason=reason,
            )
            raise MCPAuthError(reason) from exc

        # 3. Enforce bounded delegation chain depth
        depth = compute_delegation_depth(claims.act)
        if depth > self._max_delegation_depth:
            reason = (
                f"Delegation depth {depth} exceeds maximum allowed depth "
                f"({self._max_delegation_depth}) for MCP server '{server.server_id}'"
            )
            await self._audit_denial(
                actor=claims.sub,
                server_id=server.server_id,
                tool_name=mcp_tool_name,
                investigation_id=expected_investigation_id,
                trace_id=trace_id,
                reason=reason,
            )
            raise MCPAuthError(reason)

        return MCPAuthorizedContext(
            server_id=server.server_id,
            expected_audience=expected_aud,
            mcp_tool_name=mcp_tool_name,
            mapped_scope=pinned_tool.mapped_scope,
            agent_id=claims.sub,
            agent_category=claims.agent_category,
            investigation_id=claims.investigation_id,
            task_id=claims.task_id,
            delegation_depth=depth,
            claims=claims,
            pinned_tool=pinned_tool,
        )
