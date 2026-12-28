"""MCP Server Trust Registry with TLS pinning, tool allowlisting, and rug-pull schema pinning.

Architectural invariants (§4.4, Spec 04 §2):
- External MCP servers are untrusted boundaries; only allowlisted, registered servers
  and explicitly allowlisted tools may be discovered or invoked.
- Every allowlisted tool is mapped to an explicit non-prohibited TP-SentinelOS permission
  scope and pinned by `SHA256(canonical_json(descriptor))`.
- Any runtime drift in tool description, input/output JSON schema, or safety hints
  immediately raises `MCPSchemaRugPullError` and records a `POLICY_VIOLATION_ATTEMPT`.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.actions import ActionMode
from core.schemas.evidence import (
    canonical_json_bytes,
    compute_sha256,
    ensure_utc_datetime,
    validate_sha256_digest,
)
from security.audit.ledger import AuditEventType, AuditLedger
from security.risk_engine.prohibited import is_prohibited_tool, normalize_tool_id

MCPTransportType = Literal["stdio", "sse", "streamable-http"]
MCPTrustTier = Literal["internal_verified", "partner", "untrusted_external"]

_SERVER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,63}$")
_SCOPE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")


class MCPRegistryError(RuntimeError):
    """Base error raised by `MCPServerRegistry` operations."""


class MCPServerNotFoundError(MCPRegistryError):
    """Raised when referencing an unregistered `server_id`."""


class MCPTrustViolationError(PermissionError):
    """Raised on untrusted server, disabled server, unallowlisted tool, or TLS mismatch."""


class MCPSchemaRugPullError(MCPTrustViolationError):
    """Raised when an MCP tool's runtime description or schema drifts from its pinned hash."""


class MCPToolDescriptor(BaseModel):
    """Schema and safety metadata advertised by an MCP server via `tools/list`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=4096)
    input_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object"})
    output_schema: dict[str, Any] | None = None
    read_only_hint: bool = True
    destructive_hint: bool = False

    @field_validator("name")
    @classmethod
    def _non_blank_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            msg = "MCP tool name cannot be blank"
            raise ValueError(msg)
        return cleaned

    def schema_hash(self) -> str:
        """Compute deterministic SHA-256 digest over name, description, schemas, and hints."""
        payload = {
            "description": self.description,
            "destructive_hint": self.destructive_hint,
            "input_schema": self.input_schema,
            "name": self.name,
            "output_schema": self.output_schema,
            "read_only_hint": self.read_only_hint,
        }
        return compute_sha256(canonical_json_bytes(payload))


class PinnedMCPTool(BaseModel):
    """Allowlisted MCP tool pinned to its onboarding SHA-256 schema hash and Sentinel scope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    descriptor: MCPToolDescriptor
    mapped_scope: str
    execution_mode: ActionMode = "read_only"
    pinned_hash: str
    pinned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("pinned_hash")
    @classmethod
    def _check_hash(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @field_validator("pinned_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _verify_hash_matches_descriptor(self) -> PinnedMCPTool:
        expected = self.descriptor.schema_hash()
        if not hmac.compare_digest(self.pinned_hash, expected):
            msg = "PinnedMCPTool pinned_hash does not match descriptor.schema_hash()"
            raise ValueError(msg)
        if self.descriptor.destructive_hint and self.execution_mode == "read_only":
            msg = "MCP tool with destructive_hint=True cannot be pinned as read_only"
            raise ValueError(msg)
        return self


class MCPServerRegistration(BaseModel):
    """Trust configuration, transport endpoint, TLS pin, and tool allowlist for an MCP server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    display_name: str = Field(min_length=1, max_length=128)
    transport: MCPTransportType
    endpoint_uri: str = Field(min_length=1, max_length=512)
    command_args: tuple[str, ...] = ()
    trust_tier: MCPTrustTier
    tls_cert_sha256: str | None = None
    allowed_tools: tuple[str, ...] = Field(min_length=1)
    tool_scope_mappings: dict[str, str] = Field(min_length=1)
    tool_modes: dict[str, ActionMode] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=30.0)
    max_response_bytes: int = Field(default=524_288, ge=1024, le=1_048_576)
    enabled: bool = True
    pinned_tools: dict[str, PinnedMCPTool] = Field(default_factory=dict)
    registered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("server_id")
    @classmethod
    def _validate_server_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SERVER_ID_RE.match(cleaned):
            msg = f"Invalid MCP server_id: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("tls_cert_sha256")
    @classmethod
    def _validate_tls_pin(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_sha256_digest(value)

    @field_validator("registered_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _enforce_registration_invariants(self) -> MCPServerRegistration:
        uri = self.endpoint_uri.strip()
        if self.transport in {"sse", "streamable-http"}:
            is_https = uri.startswith("https://")
            is_local_http = uri.startswith(("http://127.0.0.1", "http://localhost"))
            if self.trust_tier in {"partner", "untrusted_external"}:
                if not is_https:
                    msg = (
                        f"MCP server '{self.server_id}' ({self.trust_tier}) MUST use https:// "
                        f"for {self.transport} transport"
                    )
                    raise ValueError(msg)
                if self.tls_cert_sha256 is None:
                    msg = (
                        f"MCP server '{self.server_id}' ({self.trust_tier}) MUST specify "
                        "tls_cert_sha256 certificate pinning"
                    )
                    raise ValueError(msg)
            elif not (is_https or is_local_http):
                msg = (
                    f"MCP server '{self.server_id}' must use https:// or localhost http:// "
                    f"for {self.transport} transport"
                )
                raise ValueError(msg)
        elif self.transport == "stdio":
            if any(ch in uri for ch in (";", "|", "&", "`", "$", "\n", "\r")):
                msg = f"Unsafe shell metacharacters in stdio command: {uri!r}"
                raise ValueError(msg)

        allowed_set = set(self.allowed_tools)
        if len(allowed_set) != len(self.allowed_tools):
            msg = "Duplicate tool names in allowed_tools"
            raise ValueError(msg)

        for tool_name in allowed_set:
            if tool_name not in self.tool_scope_mappings:
                msg = (
                    f"Allowlisted tool '{tool_name}' on server '{self.server_id}' "
                    "is missing an explicit SentinelOS permission mapping"
                )
                raise ValueError(msg)
            mapped = normalize_tool_id(self.tool_scope_mappings[tool_name])
            if not _SCOPE_RE.match(mapped):
                msg = f"Invalid permission scope mapping '{mapped}' for tool '{tool_name}'"
                raise ValueError(msg)
            if is_prohibited_tool(mapped):
                msg = (
                    f"MCP tool '{tool_name}' cannot map to prohibited permission '{mapped}'"
                )
                raise ValueError(msg)
        return self

    @property
    def expected_audience(self) -> str:
        """Return the strict OAuth 2.1 JWT `aud` required to call this MCP server."""
        return f"mcp:{self.server_id}"


class MCPServerRegistry:
    """Trust registry managing MCP server onboarding, TLS pinning, and tool schema pins."""

    def __init__(self, *, audit_ledger: AuditLedger | None = None) -> None:
        self._servers: dict[str, MCPServerRegistration] = {}
        self._audit_ledger = audit_ledger

    def register_server(self, registration: MCPServerRegistration) -> MCPServerRegistration:
        """Register or replace an MCP server configuration."""
        self._servers[registration.server_id] = registration
        return registration

    def get_server(self, server_id: str) -> MCPServerRegistration | None:
        """Return the registered `MCPServerRegistration`, or None."""
        return self._servers.get(server_id.strip().lower())

    def require_enabled_server(self, server_id: str) -> MCPServerRegistration:
        """Return an active registered server or raise `MCPServerNotFoundError`/`TrustViolation`."""
        cleaned = server_id.strip().lower()
        server = self._servers.get(cleaned)
        if server is None:
            msg = f"Unregistered MCP server: '{cleaned}'"
            raise MCPServerNotFoundError(msg)
        if not server.enabled:
            msg = f"MCP server '{cleaned}' is disabled"
            raise MCPTrustViolationError(msg)
        return server

    def disable_server(self, server_id: str) -> None:
        """Disable an MCP server immediately without losing its audit/pin history."""
        cleaned = server_id.strip().lower()
        server = self._servers.get(cleaned)
        if server is None:
            msg = f"Unregistered MCP server: '{cleaned}'"
            raise MCPServerNotFoundError(msg)
        self._servers[cleaned] = server.model_copy(update={"enabled": False})

    def remove_server(self, server_id: str) -> None:
        """Remove a server registration completely."""
        self._servers.pop(server_id.strip().lower(), None)

    def list_servers(
        self,
        *,
        trust_tier: MCPTrustTier | None = None,
        enabled_only: bool = True,
    ) -> list[MCPServerRegistration]:
        """List registered MCP servers sorted deterministically by `server_id`."""
        items: list[MCPServerRegistration] = []
        for sid in sorted(self._servers):
            reg = self._servers[sid]
            if enabled_only and not reg.enabled:
                continue
            if trust_tier is not None and reg.trust_tier != trust_tier:
                continue
            items.append(reg)
        return items

    def verify_tls_fingerprint(
        self,
        server_id: str,
        observed_cert_sha256: str | None,
    ) -> None:
        """Verify observed TLS certificate SHA-256 against the server's pinned fingerprint."""
        server = self.require_enabled_server(server_id)
        if server.tls_cert_sha256 is None:
            return
        if not observed_cert_sha256:
            msg = (
                f"MCP server '{server.server_id}' requires pinned TLS certificate "
                f"{server.tls_cert_sha256}, but no certificate fingerprint was observed"
            )
            raise MCPTrustViolationError(msg)
        normalized = validate_sha256_digest(observed_cert_sha256)
        if not hmac.compare_digest(normalized, server.tls_cert_sha256):
            msg = (
                f"TLS certificate fingerprint mismatch for MCP server '{server.server_id}': "
                "possible MITM or certificate substitution"
            )
            raise MCPTrustViolationError(msg)

    async def pin_discovered_tools(
        self,
        server_id: str,
        discovered: Sequence[MCPToolDescriptor],
        *,
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> dict[str, PinnedMCPTool]:
        """Pin allowlisted discovered tools to their canonical SHA-256 schema hashes."""
        server = self.require_enabled_server(server_id)
        ts = ensure_utc_datetime(now or datetime.now(UTC))
        allowed_set = set(server.allowed_tools)
        pinned: dict[str, PinnedMCPTool] = dict(server.pinned_tools)

        for descriptor in discovered:
            if descriptor.name not in allowed_set:
                continue
            mapped_scope = normalize_tool_id(server.tool_scope_mappings[descriptor.name])
            mode: ActionMode = server.tool_modes.get(
                descriptor.name,
                "privileged_write" if descriptor.destructive_hint else "read_only",
            )
            pinned[descriptor.name] = PinnedMCPTool(
                descriptor=descriptor,
                mapped_scope=mapped_scope,
                execution_mode=mode,
                pinned_hash=descriptor.schema_hash(),
                pinned_at=ts,
            )

        updated = server.model_copy(update={"pinned_tools": pinned})
        self._servers[server.server_id] = updated

        if self._audit_ledger is not None:
            await self._audit_ledger.append(
                event_type=AuditEventType.EXECUTION_COMPLETED,
                actor="integrations:mcp_registry",
                trace_id=trace_id,
                decision="allow",
                details={
                    "action": "mcp.pin_tools",
                    "server_id": server.server_id,
                    "pinned_tools": sorted(pinned.keys()),
                },
            )
        return pinned

    async def verify_tool_schema_integrity(
        self,
        server_id: str,
        observed: MCPToolDescriptor,
        *,
        trace_id: str = "unknown",
    ) -> PinnedMCPTool:
        """Verify an observed tool schema matches its pinned hash; block rug-pull mutations."""
        server = self.require_enabled_server(server_id)
        if observed.name not in server.allowed_tools:
            msg = f"Tool '{observed.name}' is not allowlisted on MCP server '{server.server_id}'"
            raise MCPTrustViolationError(msg)

        pinned = server.pinned_tools.get(observed.name)
        if pinned is None:
            msg = (
                f"Tool '{observed.name}' on MCP server '{server.server_id}' has not been "
                "discovered and pinned yet"
            )
            raise MCPTrustViolationError(msg)

        observed_hash = observed.schema_hash()
        if not hmac.compare_digest(observed_hash, pinned.pinned_hash):
            if self._audit_ledger is not None:
                await self._audit_ledger.append(
                    event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
                    actor=f"mcp:{server.server_id}",
                    trace_id=trace_id,
                    decision="deny",
                    details={
                        "action": "mcp.schema_integrity_check",
                        "server_id": server.server_id,
                        "tool_name": observed.name,
                        "expected_hash": pinned.pinned_hash,
                        "observed_hash": observed_hash,
                        "reason": "MCP tool description or schema mutated after pinning (rug-pull)",
                    },
                )
            msg = (
                f"Schema rug-pull detected on MCP server '{server.server_id}' tool "
                f"'{observed.name}': observed hash {observed_hash} != pinned {pinned.pinned_hash}"
            )
            raise MCPSchemaRugPullError(msg)

        return pinned
