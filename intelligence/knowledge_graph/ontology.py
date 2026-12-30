"""Security Knowledge Graph ontology: 10 canonical §7.2 entities and 9 typed directed edges."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal, Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.actions import ActionEnvironment
from core.schemas.events import EventSeverity
from core.schemas.evidence import ensure_utc_datetime, validate_sha256_digest

MAX_GRAPH_TRAVERSAL_HOPS = 5

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$")


class NodeLabel(StrEnum):
    """All 10 canonical Security Knowledge Graph node labels (§7.2)."""

    IP_ADDRESS = "IPAddress"
    DOMAIN = "Domain"
    USER = "User"
    DEVICE = "Device"
    PROCESS = "Process"
    NETWORK_SEGMENT = "NetworkSegment"
    VULNERABILITY = "Vulnerability"
    THREAT_CAMPAIGN = "ThreatCampaign"
    SECURITY_INCIDENT = "SecurityIncident"
    INFRASTRUCTURE_DEPENDENCY = "InfrastructureDependency"


class EdgeType(StrEnum):
    """All 9 canonical directed Security Knowledge Graph edge types (§7.2, Spec 05 §3.2)."""

    COMMUNICATES_WITH = "COMMUNICATES_WITH"
    RUNS = "RUNS"
    EXECUTED_BY = "EXECUTED_BY"
    CONNECTED_TO = "CONNECTED_TO"
    ASSOCIATED_WITH = "ASSOCIATED_WITH"
    HAS_ACCESS_TO = "HAS_ACCESS_TO"
    PROTECTED_BY = "PROTECTED_BY"
    AFFECTED_BY = "AFFECTED_BY"
    DEPENDS_ON = "DEPENDS_ON"


ALLOWED_EDGE_ENDPOINTS: dict[EdgeType, tuple[frozenset[NodeLabel], frozenset[NodeLabel]]] = {
    EdgeType.COMMUNICATES_WITH: (
        frozenset({NodeLabel.IP_ADDRESS, NodeLabel.DEVICE, NodeLabel.PROCESS}),
        frozenset({NodeLabel.IP_ADDRESS, NodeLabel.DOMAIN, NodeLabel.DEVICE}),
    ),
    EdgeType.RUNS: (
        frozenset({NodeLabel.DEVICE}),
        frozenset({NodeLabel.PROCESS}),
    ),
    EdgeType.EXECUTED_BY: (
        frozenset({NodeLabel.PROCESS}),
        frozenset({NodeLabel.USER}),
    ),
    EdgeType.CONNECTED_TO: (
        frozenset({NodeLabel.DEVICE, NodeLabel.IP_ADDRESS}),
        frozenset({NodeLabel.NETWORK_SEGMENT}),
    ),
    EdgeType.ASSOCIATED_WITH: (
        frozenset(
            {
                NodeLabel.IP_ADDRESS,
                NodeLabel.DOMAIN,
                NodeLabel.PROCESS,
                NodeLabel.USER,
                NodeLabel.DEVICE,
                NodeLabel.SECURITY_INCIDENT,
            }
        ),
        frozenset({NodeLabel.THREAT_CAMPAIGN, NodeLabel.SECURITY_INCIDENT}),
    ),
    EdgeType.HAS_ACCESS_TO: (
        frozenset({NodeLabel.USER, NodeLabel.DEVICE, NodeLabel.PROCESS}),
        frozenset(
            {
                NodeLabel.INFRASTRUCTURE_DEPENDENCY,
                NodeLabel.DEVICE,
                NodeLabel.NETWORK_SEGMENT,
            }
        ),
    ),
    EdgeType.PROTECTED_BY: (
        frozenset(
            {
                NodeLabel.NETWORK_SEGMENT,
                NodeLabel.DEVICE,
                NodeLabel.INFRASTRUCTURE_DEPENDENCY,
            }
        ),
        frozenset({NodeLabel.INFRASTRUCTURE_DEPENDENCY, NodeLabel.DEVICE}),
    ),
    EdgeType.AFFECTED_BY: (
        frozenset({NodeLabel.DEVICE, NodeLabel.INFRASTRUCTURE_DEPENDENCY, NodeLabel.PROCESS}),
        frozenset({NodeLabel.VULNERABILITY, NodeLabel.SECURITY_INCIDENT}),
    ),
    EdgeType.DEPENDS_ON: (
        frozenset({NodeLabel.INFRASTRUCTURE_DEPENDENCY, NodeLabel.DEVICE}),
        frozenset({NodeLabel.INFRASTRUCTURE_DEPENDENCY, NodeLabel.DEVICE}),
    ),
}


class GraphError(RuntimeError):
    """Base error for Security Knowledge Graph operations."""


class GraphEndpointNotFoundError(GraphError):
    """Raised when an edge references a source or target node not present in the graph."""


class _BaseEntityNode(BaseModel):
    """Shared base for all 10 typed Security Knowledge Graph node models."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    @property
    def label(self) -> NodeLabel:
        raise NotImplementedError

    @property
    def natural_key(self) -> str:
        raise NotImplementedError

    @property
    def node_id(self) -> str:
        return f"{self.label.value}:{self.natural_key}"

    def to_graph_node(self) -> GraphNode:
        """Convert typed entity model into a normalized `GraphNode` envelope."""
        return GraphNode(
            node_id=self.node_id,
            label=self.label,
            natural_key=self.natural_key,
            properties=self.model_dump(mode="json"),
        )


class IPAddressNode(_BaseEntityNode):
    """Canonical IPv4/IPv6 network address node."""

    ip: str
    is_internal: bool = False
    asn: int | None = None
    reputation_score: float = Field(default=0.0, ge=0.0, le=100.0)
    country: str = Field(default="", max_length=64)

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.IP_ADDRESS

    @property
    def natural_key(self) -> str:
        return self.ip


class DomainNode(_BaseEntityNode):
    """Normalized FQDN domain node."""

    fqdn: str
    registrar: str = Field(default="", max_length=128)
    first_seen: datetime | None = None
    reputation_score: float = Field(default=0.0, ge=0.0, le=100.0)

    @field_validator("fqdn")
    @classmethod
    def _validate_fqdn(cls, value: str) -> str:
        cleaned = value.strip().lower().rstrip(".")
        if not _DOMAIN_RE.match(cleaned):
            msg = f"Invalid FQDN domain: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("first_seen")
    @classmethod
    def _check_utc(cls, value: datetime | None) -> datetime | None:
        return ensure_utc_datetime(value) if value is not None else None

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.DOMAIN

    @property
    def natural_key(self) -> str:
        return self.fqdn


class UserNode(_BaseEntityNode):
    """Identity principal / user account node."""

    principal_id: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=1, max_length=128)
    department: str = Field(default="", max_length=128)
    privilege_tier: Literal["standard", "elevated", "admin", "service"] = "standard"
    mfa_enabled: bool = True

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.USER

    @property
    def natural_key(self) -> str:
        return self.principal_id.strip()


class DeviceNode(_BaseEntityNode):
    """Host, server, endpoint, or network appliance node."""

    asset_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(default="", max_length=256)
    ip_addresses: tuple[str, ...] = ()
    os: str = Field(default="", max_length=128)
    environment: ActionEnvironment = "lab"
    criticality: int = Field(default=50, ge=0, le=100)

    @field_validator("ip_addresses")
    @classmethod
    def _validate_ips(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(str(ipaddress.ip_address(v.strip())) for v in values)

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.DEVICE

    @property
    def natural_key(self) -> str:
        return self.asset_id.strip()


class ProcessNode(_BaseEntityNode):
    """Process execution node keyed by `device_id:pid:start_ts`."""

    process_key: str = Field(min_length=1, max_length=256)
    device_id: str = Field(min_length=1, max_length=128)
    pid: int = Field(ge=0)
    name: str = Field(min_length=1, max_length=256)
    cmdline: str = Field(default="", max_length=2048)
    sha256: str | None = None
    parent_pid: int | None = Field(default=None, ge=0)

    @field_validator("sha256")
    @classmethod
    def _validate_hash(cls, value: str | None) -> str | None:
        return validate_sha256_digest(value) if value is not None else None

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.PROCESS

    @property
    def natural_key(self) -> str:
        return self.process_key.strip()


class NetworkSegmentNode(_BaseEntityNode):
    """Subnet/VLAN network segment node."""

    segment_key: str = Field(min_length=1, max_length=128)
    cidr: str | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    zone: str = Field(default="", max_length=64)
    environment: ActionEnvironment = "lab"
    exposure_level: Literal["isolated", "internal", "dmz", "internet_facing"] = "internal"

    @field_validator("cidr")
    @classmethod
    def _validate_cidr(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_network(value.strip(), strict=False))

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.NETWORK_SEGMENT

    @property
    def natural_key(self) -> str:
        return self.segment_key.strip()


class VulnerabilityNode(_BaseEntityNode):
    """CVE vulnerability node."""

    cve_id: str
    cvss_score: float = Field(ge=0.0, le=10.0)
    kev_listed: bool = False
    exploit_available: bool = False

    @field_validator("cve_id")
    @classmethod
    def _validate_cve(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not _CVE_RE.match(cleaned):
            msg = f"Invalid CVE identifier: {value!r}"
            raise ValueError(msg)
        return cleaned

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.VULNERABILITY

    @property
    def natural_key(self) -> str:
        return self.cve_id


class ThreatCampaignNode(_BaseEntityNode):
    """Threat actor / campaign node with MITRE ATT&CK techniques."""

    campaign_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=256)
    actor: str = Field(default="", max_length=128)
    mitre_techniques: tuple[str, ...] = ()
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.THREAT_CAMPAIGN

    @property
    def natural_key(self) -> str:
        return self.campaign_id.strip()


class SecurityIncidentNode(_BaseEntityNode):
    """Security incident / investigation node."""

    investigation_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    severity: EventSeverity = "medium"
    status: str = Field(default="open", max_length=32)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.SECURITY_INCIDENT

    @property
    def natural_key(self) -> str:
        return self.investigation_id.strip()


class InfrastructureDependencyNode(_BaseEntityNode):
    """Critical business service, database, IAM, or security control dependency node."""

    service_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=256)
    tier: Literal["tier0", "tier1", "tier2", "tier3"] = "tier2"
    sla_critical: bool = False
    criticality: int = Field(default=70, ge=0, le=100)
    protecting_control_id: str | None = Field(default=None, max_length=128)

    @property
    def label(self) -> NodeLabel:
        return NodeLabel.INFRASTRUCTURE_DEPENDENCY

    @property
    def natural_key(self) -> str:
        return self.service_id.strip()


type TypedEntityNode = (
    IPAddressNode
    | DomainNode
    | UserNode
    | DeviceNode
    | ProcessNode
    | NetworkSegmentNode
    | VulnerabilityNode
    | ThreatCampaignNode
    | SecurityIncidentNode
    | InfrastructureDependencyNode
)


class GraphNode(BaseModel):
    """Driver-agnostic normalized Security Knowledge Graph vertex."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    node_id: str = Field(min_length=1, max_length=320)
    label: NodeLabel
    natural_key: str = Field(min_length=1, max_length=256)
    properties: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_id_prefix(self) -> GraphNode:
        expected = f"{self.label.value}:{self.natural_key}"
        if self.node_id != expected:
            msg = f"GraphNode node_id {self.node_id!r} must equal {expected!r}"
            raise ValueError(msg)
        return self


def normalize_node(node: TypedEntityNode | GraphNode) -> GraphNode:
    """Convert any typed entity node or `GraphNode` into a canonical `GraphNode`."""
    if isinstance(node, GraphNode):
        return node
    return node.to_graph_node()


class GraphEdge(BaseModel):
    """Directed, temporal, evidence-backed Security Knowledge Graph relationship."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    edge_type: EdgeType
    source_id: str = Field(min_length=1, max_length=320)
    source_label: NodeLabel
    target_id: str = Field(min_length=1, max_length=320)
    target_label: NodeLabel
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_ref: str
    investigation_id: UUID | None = None
    properties: dict[str, Any] = Field(default_factory=dict)

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("evidence_ref")
    @classmethod
    def _validate_evidence_ref(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @model_validator(mode="after")
    def _enforce_ontology_constraints(self) -> GraphEdge:
        if self.last_seen < self.first_seen:
            msg = "GraphEdge last_seen cannot be earlier than first_seen"
            raise ValueError(msg)
        if not self.source_id.startswith(f"{self.source_label.value}:"):
            msg = f"source_id {self.source_id!r} does not match source_label {self.source_label}"
            raise ValueError(msg)
        if not self.target_id.startswith(f"{self.target_label.value}:"):
            msg = f"target_id {self.target_id!r} does not match target_label {self.target_label}"
            raise ValueError(msg)

        allowed_src, allowed_dst = ALLOWED_EDGE_ENDPOINTS[self.edge_type]
        if self.source_label not in allowed_src:
            msg = (
                f"Edge '{self.edge_type.value}' does not permit source label "
                f"'{self.source_label.value}'"
            )
            raise ValueError(msg)
        if self.target_label not in allowed_dst:
            msg = (
                f"Edge '{self.edge_type.value}' does not permit target label "
                f"'{self.target_label.value}'"
            )
            raise ValueError(msg)
        return self

    @property
    def edge_key(self) -> tuple[str, EdgeType, str]:
        """Return canonical deduplication key `(source_id, edge_type, target_id)`."""
        return (self.source_id, self.edge_type, self.target_id)


class SubgraphResult(BaseModel):
    """Bounded subgraph snapshot returned by `KnowledgeGraphDriver.query_subgraph()`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    center_node_id: str
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()


TraversalDirection = Literal["out", "in", "both"]


@runtime_checkable
class KnowledgeGraphDriver(Protocol):
    """Isomorphic storage protocol implemented by Apache AGE and InMemoryGraphDriver."""

    async def upsert_node(self, node: TypedEntityNode | GraphNode) -> GraphNode:
        """Idempotently insert or merge a node."""
        ...

    async def get_node(self, node_id: str) -> GraphNode | None:
        """Fetch a node by canonical `node_id` (`<Label>:<natural_key>`)."""
        ...

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        """Idempotently insert or merge a directed temporal edge between existing nodes."""
        ...

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[GraphEdge]:
        """Query edges optionally filtered by endpoints, type, and temporal overlap."""
        ...

    async def query_subgraph(
        self,
        center_node_id: str,
        *,
        max_hops: int = 2,
        direction: TraversalDirection = "both",
        edge_types: Iterable[EdgeType] | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> SubgraphResult:
        """Return bounded time-windowed subgraph around `center_node_id` (`max_hops <= 5`)."""
        ...

    async def node_count(self) -> int:
        """Return total vertices currently stored."""
        ...

    async def edge_count(self) -> int:
        """Return total directed edges currently stored."""
        ...
