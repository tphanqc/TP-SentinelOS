"""High-level Security Knowledge Graph service integrating ontology, queries, and assets."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.evidence import compute_sha256
from core.storage.asset_inventory import AssetInventory
from intelligence.knowledge_graph.memory_driver import InMemoryGraphDriver
from intelligence.knowledge_graph.ontology import (
    MAX_GRAPH_TRAVERSAL_HOPS,
    DeviceNode,
    EdgeType,
    GraphEdge,
    GraphNode,
    InfrastructureDependencyNode,
    IPAddressNode,
    KnowledgeGraphDriver,
    NetworkSegmentNode,
    NodeLabel,
    SubgraphResult,
    TraversalDirection,
    TypedEntityNode,
)
from intelligence.knowledge_graph.queries import (
    AttackExposurePath,
    BlastRadiusEstimate,
    ProtectingControl,
    RelatedIncidentMatch,
    compute_asset_blast_radius,
    find_exposure_paths,
    find_protecting_controls,
    find_related_incidents,
)


class GraphRiskEnrichment(BaseModel):
    """Structured graph-derived blast-radius & control summary for RiskEngine and agents."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_resource: str
    dependent_asset_count: int = Field(default=0, ge=0)
    max_downstream_criticality: int = Field(default=0, ge=0, le=100)
    sla_critical_impacted: bool = False
    protecting_control_ids: tuple[str, ...] = ()
    related_incident_ids: tuple[str, ...] = ()


class KnowledgeGraphService:
    """Unified Security Knowledge Graph facade for agents, correlation, and risk enrichment."""

    def __init__(self, driver: KnowledgeGraphDriver | None = None) -> None:
        self._driver: KnowledgeGraphDriver = driver or InMemoryGraphDriver()

    @property
    def driver(self) -> KnowledgeGraphDriver:
        """Return the underlying `KnowledgeGraphDriver` (Apache AGE or in-memory)."""
        return self._driver

    async def upsert_node(self, node: TypedEntityNode | GraphNode) -> GraphNode:
        return await self._driver.upsert_node(node)

    async def get_node(self, node_id: str) -> GraphNode | None:
        return await self._driver.get_node(node_id)

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        return await self._driver.upsert_edge(edge)

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[GraphEdge]:
        return await self._driver.get_edges(
            source_id=source_id,
            target_id=target_id,
            edge_type=edge_type,
            since=since,
            until=until,
        )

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
        return await self._driver.query_subgraph(
            center_node_id,
            max_hops=max_hops,
            direction=direction,
            edge_types=edge_types,
            since=since,
            until=until,
        )

    async def find_exposure_paths(
        self,
        indicator: str,
        *,
        max_hops: int = MAX_GRAPH_TRAVERSAL_HOPS,
        target_labels: Iterable[NodeLabel] | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[AttackExposurePath]:
        """Trace multi-hop exposure paths from `indicator` up to `max_hops` (`<= 5`)."""
        return await find_exposure_paths(
            self._driver,
            indicator,
            max_hops=max_hops,
            target_labels=target_labels,
            since=since,
            until=until,
        )

    async def compute_asset_blast_radius(
        self,
        device_or_user_id: str,
        *,
        max_hops: int = 4,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> BlastRadiusEstimate:
        """Compute downstream impacted assets and max criticality for `device_or_user_id`."""
        return await compute_asset_blast_radius(
            self._driver,
            device_or_user_id,
            max_hops=max_hops,
            since=since,
            until=until,
        )

    async def find_protecting_controls(
        self,
        asset_id: str,
        *,
        max_hops: int = 3,
    ) -> list[ProtectingControl]:
        """Locate governing upstream firewalls and IAM controls protecting `asset_id`."""
        return await find_protecting_controls(self._driver, asset_id, max_hops=max_hops)

    async def find_related_incidents(
        self,
        entity_id: str,
        *,
        max_hops: int = 3,
    ) -> list[RelatedIncidentMatch]:
        """Locate related `SecurityIncident` nodes sharing graph paths with `entity_id`."""
        return await find_related_incidents(self._driver, entity_id, max_hops=max_hops)

    async def enrich_risk_context(
        self,
        target_resource: str,
        *,
        max_hops: int = 3,
    ) -> GraphRiskEnrichment:
        """Aggregate blast-radius, protecting controls, and linked incidents for risk scoring."""
        blast = await self.compute_asset_blast_radius(target_resource, max_hops=max_hops)
        controls = await self.find_protecting_controls(target_resource, max_hops=max_hops)
        incidents = await self.find_related_incidents(target_resource, max_hops=max_hops)
        return GraphRiskEnrichment(
            target_resource=target_resource,
            dependent_asset_count=blast.dependent_asset_count,
            max_downstream_criticality=blast.max_criticality,
            sla_critical_impacted=blast.sla_critical_impacted,
            protecting_control_ids=tuple(c.control_node.node_id for c in controls),
            related_incident_ids=tuple(i.incident_node.node_id for i in incidents),
        )

    async def sync_from_asset_inventory(self, inventory: AssetInventory) -> int:
        """Ingest `AssetInventory` assets into graph nodes (devices, subnets, firewalls, IPs)."""
        created_count = 0
        now = datetime.now(UTC)
        sync_ref = compute_sha256(b"asset_inventory_sync")

        segment_nodes: list[NetworkSegmentNode] = []
        device_nodes: list[DeviceNode] = []

        for asset in inventory.list_all():
            if asset.kind == "subnet":
                seg = NetworkSegmentNode(
                    segment_key=asset.cidr or asset.asset_id,
                    cidr=asset.cidr,
                    zone=asset.name,
                    environment=asset.environment,
                )
                await self.upsert_node(seg)
                segment_nodes.append(seg)
                created_count += 1
            elif asset.kind in {"firewall", "service", "cloud_resource"}:
                dep = InfrastructureDependencyNode(
                    service_id=asset.asset_id,
                    name=asset.name,
                    tier="tier0" if asset.criticality_score >= 90 else "tier1",
                    sla_critical=asset.criticality_score >= 85,
                    criticality=asset.criticality_score,
                )
                await self.upsert_node(dep)
                created_count += 1
            else:
                dev = DeviceNode(
                    asset_id=asset.asset_id,
                    hostname=asset.hostname or asset.name,
                    ip_addresses=asset.ip_addresses,
                    environment=asset.environment,
                    criticality=asset.criticality_score,
                )
                await self.upsert_node(dev)
                device_nodes.append(dev)
                created_count += 1
                for ip_str in asset.ip_addresses:
                    ip_node = IPAddressNode(ip=ip_str, is_internal=True)
                    await self.upsert_node(ip_node)
                    created_count += 1

        # Connect devices to matching CIDR subnets automatically
        for dev in device_nodes:
            for ip_str in dev.ip_addresses:
                for seg in segment_nodes:
                    if seg.cidr is not None:
                        matches = inventory.find_by_ip(ip_str)
                        if any(m.cidr == seg.cidr for m in matches):
                            await self.upsert_edge(
                                GraphEdge(
                                    edge_type=EdgeType.CONNECTED_TO,
                                    source_id=dev.node_id,
                                    source_label=NodeLabel.DEVICE,
                                    target_id=seg.node_id,
                                    target_label=NodeLabel.NETWORK_SEGMENT,
                                    first_seen=now,
                                    last_seen=now,
                                    confidence=1.0,
                                    evidence_ref=sync_ref,
                                )
                            )
        return created_count
