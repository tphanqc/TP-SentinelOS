"""Canonical firewall models, capability protocols, and safety invariants."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Literal, Protocol, runtime_checkable
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.actions import ActionEnvironment, ExecutionGrant
from core.schemas.evidence import ensure_utc_datetime
from integrations.base.connector import ConnectorError
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    GraphEdge,
    GraphNode,
    NetworkSegmentNode,
)

FirewallAction = Literal["allow", "deny", "drop", "reject"]
FirewallProtocol = Literal["any", "tcp", "udp", "icmp"]
ZoneExposure = Literal["isolated", "internal", "dmz", "internet_facing"]
ConnectionState = Literal["established", "syn_sent", "terminated"]

_ANY_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})


class FirewallError(ConnectorError):
    """Base exception for firewall adapter operations."""


class FirewallProhibitedOperationError(FirewallError):
    """Raised unconditionally for permanently prohibited firewall operations (e.g. disable)."""


class FirewallAuthorizationError(FirewallError):
    """Raised when a privileged firewall write lacks a valid AgentTrust `ExecutionGrant`."""


class FirewallRuleNotFoundError(FirewallError):
    """Raised when a referenced firewall rule ID does not exist."""


class FirewallSnapshotNotFoundError(FirewallError):
    """Raised when a referenced firewall configuration snapshot ID does not exist."""


class MutatingCommandBlockedError(FirewallProhibitedOperationError):
    """Raised when any non-allowlisted or mutating CLI command is attempted on a RO adapter."""


def normalize_cidr(value: str) -> str:
    """Normalize `"any"`, a single IPv4/IPv6 address, or CIDR notation into canonical CIDR."""
    cleaned = value.strip().lower()
    if cleaned in {"any", "*"}:
        return "0.0.0.0/0"
    if "/" in cleaned:
        return str(ipaddress.ip_network(cleaned, strict=False))
    addr = ipaddress.ip_address(cleaned)
    prefix = 32 if addr.version == 4 else 128
    return f"{addr}/{prefix}"


class FirewallZone(BaseModel):
    """Logical firewall security zone / network segment definition."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    zone_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    cidrs: tuple[str, ...] = Field(min_length=1)
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    exposure_level: ZoneExposure = "internal"
    environment: ActionEnvironment = "lab"

    @field_validator("cidrs")
    @classmethod
    def _validate_cidrs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(normalize_cidr(v) for v in values)

    def contains_ip(self, ip_str: str) -> bool:
        """Return True if `ip_str` falls within any CIDR assigned to this zone."""
        addr = ipaddress.ip_address(ip_str.strip())
        for cidr in self.cidrs:
            net = ipaddress.ip_network(cidr, strict=False)
            if addr.version == net.version and addr in net:
                return True
        return False


class FirewallRule(BaseModel):
    """Ordered firewall ACL rule enforcing non-overridable allow-any-any prevention."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(min_length=1, max_length=128)
    priority: int = Field(ge=1, le=65535)
    action: FirewallAction
    src_cidr: str = "0.0.0.0/0"
    dst_cidr: str = "0.0.0.0/0"
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    dst_port_range: tuple[int, int] | None = None
    proto: FirewallProtocol = "any"
    src_zone: str | None = Field(default=None, max_length=64)
    dst_zone: str | None = Field(default=None, max_length=64)
    description: str = Field(default="", max_length=512)
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str = Field(default="system", min_length=1, max_length=128)
    grant_id: UUID | None = None

    @field_validator("src_cidr", "dst_cidr")
    @classmethod
    def _norm_cidr(cls, value: str) -> str:
        return normalize_cidr(value)

    @field_validator("created_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _enforce_rule_invariants(self) -> FirewallRule:
        if self.dst_port_range is not None:
            start, end = self.dst_port_range
            if start < 1 or end > 65535 or start > end:
                msg = f"Invalid dst_port_range: {self.dst_port_range!r}"
                raise ValueError(msg)
        # Non-overridable invariant: prohibit allow-any-any wildcard rules
        if (
            self.action == "allow"
            and self.src_cidr in _ANY_CIDRS
            and self.dst_cidr in _ANY_CIDRS
            and self.dst_port is None
            and self.dst_port_range is None
            and self.proto == "any"
        ):
            msg = "Prohibited firewall rule: 'allow any to any' rules are permanently forbidden"
            raise FirewallProhibitedOperationError(msg)
        return self

    def matches_packet(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        proto: str,
        src_zone: str | None = None,
        dst_zone: str | None = None,
    ) -> bool:
        """Return True if this enabled rule matches the given packet 4-tuple and zones."""
        if not self.enabled:
            return False
        norm_proto = proto.strip().lower()
        if self.proto != "any" and self.proto != norm_proto:
            return False
        if self.src_zone is not None and src_zone != self.src_zone:
            return False
        if self.dst_zone is not None and dst_zone != self.dst_zone:
            return False

        src_addr = ipaddress.ip_address(src_ip.strip())
        dst_addr = ipaddress.ip_address(dst_ip.strip())
        src_net = ipaddress.ip_network(self.src_cidr, strict=False)
        dst_net = ipaddress.ip_network(self.dst_cidr, strict=False)

        if src_addr.version != src_net.version or src_addr not in src_net:
            return False
        if dst_addr.version != dst_net.version or dst_addr not in dst_net:
            return False

        if self.dst_port is not None and dst_port != self.dst_port:
            return False
        if self.dst_port_range is not None:
            low, high = self.dst_port_range
            if not (low <= dst_port <= high):
                return False
        return True


class ActiveConnection(BaseModel):
    """Entry in the stateful firewall's active connection tracking table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    connection_id: str = Field(default_factory=lambda: f"conn-{uuid4().hex[:12]}")
    src_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_ip: str
    dst_port: int = Field(ge=0, le=65535)
    proto: FirewallProtocol = "tcp"
    state: ConnectionState = "established"
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    bytes_sent: int = Field(default=0, ge=0)
    bytes_received: int = Field(default=0, ge=0)
    matched_rule_id: str | None = None

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))

    @field_validator("started_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class FirewallSnapshot(BaseModel):
    """Immutable point-in-time firewall configuration revision for deterministic rollback."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    snapshot_id: str
    revision: int = Field(ge=0)
    firewall_id: str
    rules: tuple[FirewallRule, ...]
    zones: tuple[FirewallZone, ...]
    config_sha256: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    reason: str = ""
    evidence_digest: str = ""


class PacketEvaluationResult(BaseModel):
    """Deterministic outcome of evaluating a synthetic packet against ordered ACL rules."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    src_zone: str | None = None
    dst_zone: str | None = None
    verdict: Literal["allowed", "blocked"]
    action: FirewallAction
    matched_rule_id: str | None = None
    matched_priority: int | None = None
    reason: str = ""
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FlowVerificationResult(BaseModel):
    """Result of verifying whether a target network flow is completely blocked."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    blocked: bool
    packet_evaluation: PacketEvaluationResult
    remaining_active_connections: int = Field(default=0, ge=0)
    evidence_digest: str = ""


class StagedRuleChange(BaseModel):
    """Read-only dry-run impact preview of a proposed firewall rule change."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stage_id: UUID = Field(default_factory=uuid4)
    operation: Literal["add_block_rule", "remove_rule"]
    proposed_rule: FirewallRule | None = None
    target_rule_id: str | None = None
    affected_active_connections: tuple[str, ...] = ()
    config_diff_summary: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FirewallMutationResult(BaseModel):
    """Auditable result of an AgentTrust-authorized firewall state mutation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    firewall_id: str
    operation: str
    revision: int = Field(ge=1)
    previous_snapshot_id: str
    new_snapshot_id: str
    rule_id: str | None = None
    terminated_connections: tuple[str, ...] = ()
    grant_id: UUID
    evidence_digest: str
    applied_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


@runtime_checkable
class FirewallAdapter(Protocol):
    """Read/write separated protocol for TP-SentinelOS firewall integrations."""

    def list_rules(self) -> tuple[FirewallRule, ...]:
        """Read-only: return ordered ACL rules."""
        ...

    def simulate_packet(
        self,
        src: str,
        dst: str,
        port: int,
        proto: str = "tcp",
    ) -> PacketEvaluationResult:
        """Read-only: evaluate a synthetic packet against ordered ACL rules."""
        ...

    def verify_flow_blocked(
        self,
        src: str,
        dst: str,
        port: int,
        proto: str = "tcp",
    ) -> FlowVerificationResult:
        """Read-only: verify a flow is dropped and has zero active sessions."""
        ...

    async def add_block_rule(
        self,
        *,
        dst_cidr: str,
        grant: ExecutionGrant,
        src_cidr: str = "0.0.0.0/0",
        dst_port: int | None = None,
        proto: FirewallProtocol = "any",
        priority: int = 100,
        description: str = "",
        investigation_id: UUID | None = None,
    ) -> FirewallMutationResult:
        """Privileged write: apply a block rule (requires valid `ExecutionGrant`)."""
        ...

    async def restore_snapshot(
        self,
        snapshot_id: str,
        *,
        grant: ExecutionGrant,
        reason: str = "rollback",
        investigation_id: UUID | None = None,
    ) -> FirewallMutationResult:
        """Privileged write: roll back firewall configuration to `snapshot_id`."""
        ...


class NetworkInterfaceInfo(BaseModel):
    """Normalized network interface and IP/subnet binding discovered from a router/firewall."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=128)
    ip_address: str | None = None
    cidr: str | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    zone: str = ""
    status: Literal["up", "down", "admin_down", "unknown"] = "unknown"
    description: str = ""


class RouteEntry(BaseModel):
    """Normalized routing table entry discovered from Cisco IOS-XE/ASA or Juniper Junos."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    destination_cidr: str
    next_hop: str | None = None
    interface: str = ""
    protocol: str = "unknown"
    metric: int | None = Field(default=None, ge=0)
    administrative_distance: int | None = Field(default=None, ge=0)

    @field_validator("destination_cidr")
    @classmethod
    def _norm_dest(cls, value: str) -> str:
        return normalize_cidr(value)


class DiscoveredFirewallTopology(BaseModel):
    """Normalized topology, routes, ACLs, and KG entities discovered in read-only mode."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    device_id: str
    vendor: Literal["cisco", "juniper"]
    platform: str
    hostname: str
    environment: ActionEnvironment = "lab"
    interfaces: tuple[NetworkInterfaceInfo, ...] = ()
    routes: tuple[RouteEntry, ...] = ()
    acl_rules: tuple[FirewallRule, ...] = ()
    overly_permissive_rules: tuple[str, ...] = ()
    firewall_node: DeviceNode
    segments: tuple[NetworkSegmentNode, ...] = ()
    kg_nodes: tuple[GraphNode, ...] = ()
    kg_edges: tuple[GraphEdge, ...] = ()
    evidence_digests: tuple[str, ...] = ()


@runtime_checkable
class ReadOnlyCommandTransport(Protocol):
    """Minimal read-only CLI transport protocol (SSH/NETCONF/RESTCONF or offline fixture)."""

    async def execute_readonly(self, command: str) -> str:
        """Execute a strictly pre-validated read-only operational command and return stdout."""
        ...


class StaticCommandTransport:
    """Deterministic in-memory command transport for offline lab/unit discovery testing."""

    def __init__(self, outputs: Mapping[str, str]) -> None:
        self._outputs: dict[str, str] = {
            " ".join(cmd.strip().lower().split()): out for cmd, out in outputs.items()
        }
        self.executed_commands: list[str] = []

    async def execute_readonly(self, command: str) -> str:
        norm = " ".join(command.strip().lower().split())
        self.executed_commands.append(norm)
        return self._outputs.get(norm, "")
