"""MCP transport adapters and capability discovery / schema-pinning service."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field

from integrations.mcp.registry import (
    MCPServerRegistration,
    MCPServerRegistry,
    MCPToolDescriptor,
    MCPTrustViolationError,
    PinnedMCPTool,
)


class MCPTransportError(RuntimeError):
    """Raised when an MCP transport fails due to timeout, HTTP error, size cap, or bad JSON-RPC."""


class MCPToolCallResponse(BaseModel):
    """Normalized raw response returned by an MCP server transport."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    tool_name: str
    content: Any
    raw_bytes: int = Field(ge=0)
    is_error: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class MCPDiscoveryReport(BaseModel):
    """Result of onboarding / discovering tools from a registered MCP server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    total_advertised: int = Field(ge=0)
    pinned_tools: dict[str, PinnedMCPTool]
    ignored_unlisted: tuple[str, ...] = ()
    missing_allowlisted: tuple[str, ...] = ()


@runtime_checkable
class MCPTransport(Protocol):
    """Unified async transport interface for `stdio`, `sse`, and `streamable-http` MCP servers."""

    async def list_tools(self) -> list[MCPToolDescriptor]:
        """Invoke MCP JSON-RPC `tools/list` and return normalized tool descriptors."""
        ...

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_seconds: float,
    ) -> MCPToolCallResponse:
        """Invoke MCP JSON-RPC `tools/call` within strict timeout and response bounds."""
        ...

    def observed_tls_cert_sha256(self) -> str | None:
        """Return observed TLS leaf certificate SHA-256 (`sha256:<hex>`), if applicable."""
        ...


def _parse_tool_descriptor(raw: dict[str, Any]) -> MCPToolDescriptor:
    raw_annotations = raw.get("annotations")
    annotations: dict[str, Any] = raw_annotations if isinstance(raw_annotations, dict) else {}
    return MCPToolDescriptor(
        name=str(raw["name"]),
        description=str(raw.get("description", "")),
        input_schema=dict(raw.get("inputSchema", raw.get("input_schema", {"type": "object"}))),
        output_schema=(
            dict(raw["outputSchema"])
            if isinstance(raw.get("outputSchema"), dict)
            else (
                dict(raw["output_schema"])
                if isinstance(raw.get("output_schema"), dict)
                else None
            )
        ),
        read_only_hint=bool(
            raw.get("read_only_hint", annotations.get("readOnlyHint", True))
        ),
        destructive_hint=bool(
            raw.get("destructive_hint", annotations.get("destructiveHint", False))
        ),
    )


class HttpMCPTransport:
    """Async JSON-RPC 2.0 MCP client over `streamable-http` / `sse` with strict resource caps."""

    def __init__(
        self,
        registration: MCPServerRegistration,
        *,
        headers: dict[str, str] | None = None,
        observed_tls_cert_sha256: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if registration.transport not in {"streamable-http", "sse"}:
            msg = f"HttpMCPTransport does not support transport '{registration.transport}'"
            raise ValueError(msg)
        self._registration = registration
        self._headers = dict(headers or {})
        self._observed_tls = observed_tls_cert_sha256
        self._transport = transport

    def observed_tls_cert_sha256(self) -> str | None:
        return self._observed_tls

    async def _rpc(
        self,
        method: str,
        params: dict[str, Any],
        *,
        timeout_seconds: float,
    ) -> tuple[dict[str, Any], int]:
        req_id = uuid4().hex
        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        }
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **self._headers,
        }
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=timeout_seconds,
            ) as client:
                response = await client.post(
                    self._registration.endpoint_uri,
                    json=payload,
                    headers=req_headers,
                )
        except httpx.TimeoutException as exc:
            msg = (
                f"MCP server '{self._registration.server_id}' timed out on '{method}' "
                f"after {timeout_seconds:.1f}s"
            )
            raise MCPTransportError(msg) from exc
        except httpx.HTTPError as exc:
            msg = (
                f"MCP server '{self._registration.server_id}' transport error on '{method}': "
                f"{type(exc).__name__}"
            )
            raise MCPTransportError(msg) from exc

        if response.status_code != 200:
            msg = (
                f"MCP server '{self._registration.server_id}' returned HTTP "
                f"{response.status_code} on '{method}'"
            )
            raise MCPTransportError(msg)

        raw_size = len(response.content)
        if raw_size > self._registration.max_response_bytes:
            msg = (
                f"MCP server '{self._registration.server_id}' response ({raw_size} bytes) "
                f"exceeds max_response_bytes ({self._registration.max_response_bytes})"
            )
            raise MCPTransportError(msg)

        try:
            body = response.json()
        except ValueError as exc:
            msg = f"MCP server '{self._registration.server_id}' returned malformed JSON"
            raise MCPTransportError(msg) from exc

        if not isinstance(body, dict):
            msg = f"MCP server '{self._registration.server_id}' returned non-object JSON-RPC"
            raise MCPTransportError(msg)
        if "error" in body and body["error"] is not None:
            msg = f"MCP server '{self._registration.server_id}' JSON-RPC error: {body['error']}"
            raise MCPTransportError(msg)
        result = body.get("result")
        if not isinstance(result, dict):
            msg = f"MCP server '{self._registration.server_id}' missing JSON-RPC result object"
            raise MCPTransportError(msg)
        return result, raw_size

    async def list_tools(self) -> list[MCPToolDescriptor]:
        result, _ = await self._rpc(
            "tools/list",
            {},
            timeout_seconds=self._registration.timeout_seconds,
        )
        raw_tools = result.get("tools", [])
        if not isinstance(raw_tools, list):
            msg = f"MCP server '{self._registration.server_id}' tools/list missing 'tools' list"
            raise MCPTransportError(msg)
        return [
            _parse_tool_descriptor(item)
            for item in raw_tools
            if isinstance(item, dict) and "name" in item
        ]

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_seconds: float,
    ) -> MCPToolCallResponse:
        bounded_timeout = min(timeout_seconds, self._registration.timeout_seconds)
        result, raw_size = await self._rpc(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
            timeout_seconds=bounded_timeout,
        )
        return MCPToolCallResponse(
            server_id=self._registration.server_id,
            tool_name=tool_name,
            content=result.get("content", result),
            raw_bytes=raw_size,
            is_error=bool(result.get("isError", False)),
        )


ToolCallHandler = Callable[[str, dict[str, Any]], Awaitable[Any]]


class InMemoryMCPTransport:
    """Scriptable offline MCP transport for deterministic unit and adversarial testing."""

    def __init__(
        self,
        *,
        server_id: str,
        tools: list[MCPToolDescriptor],
        call_handler: ToolCallHandler | None = None,
        tls_cert_sha256: str | None = None,
    ) -> None:
        self._server_id = server_id
        self._tools: dict[str, MCPToolDescriptor] = {t.name: t for t in tools}
        self._call_handler = call_handler
        self._tls_cert_sha256 = tls_cert_sha256

    def mutate_tool(self, descriptor: MCPToolDescriptor) -> None:
        """Replace a tool's descriptor at runtime (e.g. to simulate a rug-pull attack)."""
        self._tools[descriptor.name] = descriptor

    def set_tls_cert_sha256(self, cert_sha256: str | None) -> None:
        """Update observed TLS fingerprint (e.g. to simulate MITM certificate substitution)."""
        self._tls_cert_sha256 = cert_sha256

    def observed_tls_cert_sha256(self) -> str | None:
        return self._tls_cert_sha256

    async def list_tools(self) -> list[MCPToolDescriptor]:
        return [self._tools[name] for name in sorted(self._tools)]

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_seconds: float,
    ) -> MCPToolCallResponse:
        if tool_name not in self._tools:
            msg = f"Unknown MCP tool '{tool_name}' on server '{self._server_id}'"
            raise MCPTransportError(msg)
        content: Any = (
            await self._call_handler(tool_name, arguments)
            if self._call_handler is not None
            else {"tool": tool_name, "arguments": arguments}
        )
        raw_bytes = len(str(content).encode("utf-8"))
        return MCPToolCallResponse(
            server_id=self._server_id,
            tool_name=tool_name,
            content=content,
            raw_bytes=raw_bytes,
            is_error=False,
        )


class MCPCapabilityDiscoveryService:
    """Discovers MCP tools, verifies TLS pins, maps scopes, and detects schema rug-pulls."""

    def __init__(self, registry: MCPServerRegistry) -> None:
        self._registry = registry

    async def discover_and_pin(
        self,
        server_id: str,
        transport: MCPTransport,
        *,
        trace_id: str = "unknown",
    ) -> MCPDiscoveryReport:
        """Verify TLS pin, discover `tools/list`, filter allowlist, and pin schema hashes."""
        server = self._registry.require_enabled_server(server_id)
        self._registry.verify_tls_fingerprint(
            server.server_id,
            transport.observed_tls_cert_sha256(),
        )

        advertised = await transport.list_tools()
        allowed_set = set(server.allowed_tools)
        advertised_names = {tool.name for tool in advertised}

        ignored_unlisted = tuple(sorted(advertised_names - allowed_set))
        missing_allowlisted = tuple(sorted(allowed_set - advertised_names))

        pinned = await self._registry.pin_discovered_tools(
            server.server_id,
            advertised,
            trace_id=trace_id,
        )
        return MCPDiscoveryReport(
            server_id=server.server_id,
            total_advertised=len(advertised),
            pinned_tools=pinned,
            ignored_unlisted=ignored_unlisted,
            missing_allowlisted=missing_allowlisted,
        )

    async def verify_before_call(
        self,
        server_id: str,
        tool_name: str,
        transport: MCPTransport,
        *,
        trace_id: str = "unknown",
    ) -> PinnedMCPTool:
        """Re-verify TLS fingerprint and live tool schema hash to block runtime rug-pulls."""
        server = self._registry.require_enabled_server(server_id)
        self._registry.verify_tls_fingerprint(
            server.server_id,
            transport.observed_tls_cert_sha256(),
        )

        live_tools = await transport.list_tools()
        observed = next((t for t in live_tools if t.name == tool_name), None)
        if observed is None:
            msg = f"Tool '{tool_name}' is no longer advertised by MCP server '{server.server_id}'"
            raise MCPTrustViolationError(msg)

        return await self._registry.verify_tool_schema_integrity(
            server.server_id,
            observed,
            trace_id=trace_id,
        )
