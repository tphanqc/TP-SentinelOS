"""MCP Security Gateway: server trust registry, discovery, and token delegation validation."""

from integrations.mcp.auth import (
    DEFAULT_MAX_DELEGATION_DEPTH,
    MCPAuthError,
    MCPAuthorizedContext,
    MCPAuthValidator,
    compute_delegation_depth,
)
from integrations.mcp.client import (
    HttpMCPTransport,
    InMemoryMCPTransport,
    MCPCapabilityDiscoveryService,
    MCPDiscoveryReport,
    MCPToolCallResponse,
    MCPTransport,
    MCPTransportError,
)
from integrations.mcp.registry import (
    MCPRegistryError,
    MCPSchemaRugPullError,
    MCPServerNotFoundError,
    MCPServerRegistration,
    MCPServerRegistry,
    MCPToolDescriptor,
    MCPTransportType,
    MCPTrustTier,
    MCPTrustViolationError,
    PinnedMCPTool,
)

__all__ = [
    "DEFAULT_MAX_DELEGATION_DEPTH",
    "HttpMCPTransport",
    "InMemoryMCPTransport",
    "MCPAuthError",
    "MCPAuthValidator",
    "MCPAuthorizedContext",
    "MCPCapabilityDiscoveryService",
    "MCPDiscoveryReport",
    "MCPRegistryError",
    "MCPSchemaRugPullError",
    "MCPServerNotFoundError",
    "MCPServerRegistration",
    "MCPServerRegistry",
    "MCPToolCallResponse",
    "MCPToolDescriptor",
    "MCPTransport",
    "MCPTransportError",
    "MCPTransportType",
    "MCPTrustTier",
    "MCPTrustViolationError",
    "PinnedMCPTool",
    "compute_delegation_depth",
]
