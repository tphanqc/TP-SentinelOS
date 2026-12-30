"""Multi-hop Security Knowledge Graph traversal, blast-radius, and control queries (§7.2)."""

from __future__ import annotations

import ipaddress
from collections import deque
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from intelligence.knowledge_graph.ontology import (
    MAX_GRAPH_TRAVERSAL_HOPS,
    EdgeType,
    GraphEdge,
    GraphNode,
    KnowledgeGraphDriver,
    NodeLabel,
    SubgraphResult,
)

_BIDIRECTIONAL_ATTACK_EDGES: frozenset[EdgeType] = frozenset({EdgeType.COMMUNICATES_WITH})
_DEFAULT_EXPOSURE_TARGETS: frozenset[NodeLabel] = frozenset(
    {
        NodeLabel.INFRASTRUCTURE_DEPENDENCY,
        NodeLabel.THREAT_CAMPAIGN,
        NodeLabel.SECURITY_INCIDENT,
        NodeLabel.USER,
    }
)
_INDICATOR_LABELS: frozenset[NodeLabel] = frozenset(
    {
        NodeLabel.IP_ADDRESS,
        NodeLabel.DOMAIN,
        NodeLabel.THREAT_CAMPAIGN,
        NodeLabel.VULNERABILITY,
        NodeLabel.PROCESS,
    }
)


class GraphPathStep(BaseModel):
    """Single directed hop along a discovered Security Knowledge Graph path."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    edge_type: EdgeType
    from_node_id: str
    to_node_id: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_ref: str


class AttackExposurePath(BaseModel):
    """Multi-hop path tracing relationships from an indicator to assets, controls, or campaigns."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    start_node_id: str
    end_node_id: str
    end_label: NodeLabel
    hop_count: int = Field(ge=1, le=MAX_GRAPH_TRAVERSAL_HOPS)
    node_ids: tuple[str, ...]
    steps: tuple[GraphPathStep, ...]
    path_confidence: float = Field(ge=0.0, le=1.0)
    target_criticality: int = Field(default=0, ge=0, le=100)
    reaches_sensitive_asset: bool = False


class BlastRadiusEstimate(BaseModel):
    """Downstream blast-radius summary computed from graph dependencies and access edges."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    root_node_id: str
    impacted_node_ids: tuple[str, ...] = ()
    impacted_devices: tuple[str, ...] = ()
    impacted_dependencies: tuple[str, ...] = ()
    impacted_users: tuple[str, ...] = ()
    dependent_asset_count: int = Field(default=0, ge=0)
    max_criticality: int = Field(default=0, ge=0, le=100)
    sla_critical_impacted: bool = False
    paths_evaluated: int = Field(default=0, ge=0)


class ProtectingControl(BaseModel):
    """Upstream security control (firewall, IAM boundary, WAF) protecting an asset."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_node: GraphNode
    hops_from_asset: int = Field(ge=1, le=MAX_GRAPH_TRAVERSAL_HOPS)
    path_node_ids: tuple[str, ...]
    via_segment_id: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)


class RelatedIncidentMatch(BaseModel):
    """Historical or active `SecurityIncident` connected to a queried entity."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_node: GraphNode
    hops_from_entity: int = Field(ge=1, le=MAX_GRAPH_TRAVERSAL_HOPS)
    connecting_path: tuple[str, ...]
    shared_indicators: tuple[str, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)


def _extract_criticality(node: GraphNode) -> int:
    props: dict[str, Any] = node.properties
    raw = props.get("criticality")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return max(0, min(100, int(raw)))
    if node.label == NodeLabel.INFRASTRUCTURE_DEPENDENCY:
        tier = str(props.get("tier", "tier2")).lower()
        tier_defaults = {"tier0": 95, "tier1": 85, "tier2": 65, "tier3": 40}
        return tier_defaults.get(tier, 65)
    if node.label == NodeLabel.USER:
        priv = str(props.get("privilege_tier", "standard")).lower()
        priv_defaults = {"admin": 90, "elevated": 75, "service": 70, "standard": 40}
        return priv_defaults.get(priv, 40)
    return 0


def _is_sensitive_node(node: GraphNode) -> bool:
    if node.label == NodeLabel.INFRASTRUCTURE_DEPENDENCY:
        return True
    if bool(node.properties.get("sla_critical", False)):
        return True
    return _extract_criticality(node) >= 75


async def resolve_node_id(
    driver: KnowledgeGraphDriver,
    identifier: str,
) -> str | None:
    """Resolve either a canonical `<Label>:<key>` or bare indicator/asset ID into a `node_id`."""
    cleaned = identifier.strip()
    if not cleaned:
        return None

    direct = await driver.get_node(cleaned)
    if direct is not None:
        return direct.node_id

    # Try stripping resource prefixes like "host:prod-web-01" or "device:fw-prod-01"
    bare = cleaned.split(":", 1)[1].strip() if ":" in cleaned else cleaned

    # Check if bare string is an IP address
    candidates: list[str] = []
    try:
        canonical_ip = str(ipaddress.ip_address(bare))
        candidates.append(f"{NodeLabel.IP_ADDRESS.value}:{canonical_ip}")
    except ValueError:
        pass

    for label in (
        NodeLabel.DEVICE,
        NodeLabel.USER,
        NodeLabel.INFRASTRUCTURE_DEPENDENCY,
        NodeLabel.NETWORK_SEGMENT,
        NodeLabel.DOMAIN,
        NodeLabel.PROCESS,
        NodeLabel.VULNERABILITY,
        NodeLabel.THREAT_CAMPAIGN,
        NodeLabel.SECURITY_INCIDENT,
    ):
        candidates.append(f"{label.value}:{bare}")
        if bare != bare.lower():
            candidates.append(f"{label.value}:{bare.lower()}")
        if bare != bare.upper():
            candidates.append(f"{label.value}:{bare.upper()}")

    for candidate in candidates:
        found = await driver.get_node(candidate)
        if found is not None:
            return found.node_id
    return None


def _build_directed_adjacency(
    subgraph: SubgraphResult,
    *,
    bidirectional_types: frozenset[EdgeType] = frozenset(),
    reverse_types: frozenset[EdgeType] = frozenset(),
) -> tuple[dict[str, GraphNode], dict[str, list[tuple[str, GraphEdge]]]]:
    nodes_by_id = {n.node_id: n for n in subgraph.nodes}
    adj: dict[str, list[tuple[str, GraphEdge]]] = {nid: [] for nid in nodes_by_id}

    for edge in subgraph.edges:
        if edge.edge_type in reverse_types:
            adj.setdefault(edge.target_id, []).append((edge.source_id, edge))
        else:
            adj.setdefault(edge.source_id, []).append((edge.target_id, edge))
        if edge.edge_type in bidirectional_types:
            adj.setdefault(edge.target_id, []).append((edge.source_id, edge))

    for nid in adj:
        adj[nid].sort(key=lambda item: (item[0], item[1].edge_type.value))
    return nodes_by_id, adj


def _validate_max_hops(max_hops: int) -> None:
    if max_hops < 1 or max_hops > MAX_GRAPH_TRAVERSAL_HOPS:
        msg = f"max_hops must be in 1..{MAX_GRAPH_TRAVERSAL_HOPS}, got {max_hops}"
        raise ValueError(msg)


async def find_exposure_paths(
    driver: KnowledgeGraphDriver,
    indicator: str,
    *,
    max_hops: int = MAX_GRAPH_TRAVERSAL_HOPS,
    target_labels: Iterable[NodeLabel] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[AttackExposurePath]:
    """Discover bounded cycle-free multi-hop exposure paths from `indicator` (`max_hops <= 5`).

    Traces full attack and containment paths such as:
    - `Suspicious IP -> Internal Server -> Process -> User -> Sensitive System`
    - `Suspicious IP -> Internal Server -> Network Segment -> Firewall`
    - `Suspicious IP -> Threat Campaign`
    """
    _validate_max_hops(max_hops)
    start_id = await resolve_node_id(driver, indicator)
    if start_id is None:
        return []

    subgraph = await driver.query_subgraph(
        start_id,
        max_hops=max_hops,
        direction="both",
        since=since,
        until=until,
    )
    nodes_by_id, adj = _build_directed_adjacency(
        subgraph,
        bidirectional_types=_BIDIRECTIONAL_ATTACK_EDGES,
    )
    targets = set(target_labels) if target_labels is not None else set(_DEFAULT_EXPOSURE_TARGETS)

    discovered: list[AttackExposurePath] = []

    def _dfs(
        current_id: str,
        node_chain: list[str],
        step_chain: list[GraphPathStep],
        confidence_prod: float,
    ) -> None:
        if len(step_chain) >= max_hops:
            return
        for next_id, edge in adj.get(current_id, []):
            if next_id in node_chain:
                continue
            next_node = nodes_by_id.get(next_id)
            if next_node is None:
                continue

            step = GraphPathStep(
                edge_type=edge.edge_type,
                from_node_id=current_id,
                to_node_id=next_id,
                confidence=edge.confidence,
                evidence_ref=edge.evidence_ref,
            )
            new_nodes = [*node_chain, next_id]
            new_steps = [*step_chain, step]
            new_conf = round(confidence_prod * edge.confidence, 6)

            if next_node.label in targets:
                crit = _extract_criticality(next_node)
                discovered.append(
                    AttackExposurePath(
                        start_node_id=start_id,
                        end_node_id=next_id,
                        end_label=next_node.label,
                        hop_count=len(new_steps),
                        node_ids=tuple(new_nodes),
                        steps=tuple(new_steps),
                        path_confidence=new_conf,
                        target_criticality=crit,
                        reaches_sensitive_asset=_is_sensitive_node(next_node),
                    )
                )

            _dfs(next_id, new_nodes, new_steps, new_conf)

    _dfs(start_id, [start_id], [], 1.0)

    discovered.sort(
        key=lambda p: (
            p.reaches_sensitive_asset,
            p.target_criticality,
            p.path_confidence,
            -p.hop_count,
            p.node_ids,
        ),
        reverse=True,
    )
    return discovered


async def compute_asset_blast_radius(
    driver: KnowledgeGraphDriver,
    device_or_user_id: str,
    *,
    max_hops: int = 4,
    since: datetime | None = None,
    until: datetime | None = None,
) -> BlastRadiusEstimate:
    """Estimate downstream impacted assets and max criticality for RiskEngine dimension B."""
    _validate_max_hops(max_hops)
    root_id = await resolve_node_id(driver, device_or_user_id)
    if root_id is None:
        return BlastRadiusEstimate(root_node_id=device_or_user_id)

    subgraph = await driver.query_subgraph(
        root_id,
        max_hops=max_hops,
        direction="both",
        since=since,
        until=until,
    )
    nodes_by_id = {n.node_id: n for n in subgraph.nodes}
    root_node = nodes_by_id.get(root_id)
    if root_node is None:
        return BlastRadiusEstimate(root_node_id=root_id)

    # Impact propagates along:
    # - Outgoing: HAS_ACCESS_TO, DEPENDS_ON, RUNS, EXECUTED_BY, COMMUNICATES_WITH
    # - Incoming: DEPENDS_ON (services depending on this asset break if it is isolated!)
    out_impact_edges = frozenset(
        {
            EdgeType.HAS_ACCESS_TO,
            EdgeType.DEPENDS_ON,
            EdgeType.RUNS,
            EdgeType.EXECUTED_BY,
            EdgeType.COMMUNICATES_WITH,
        }
    )
    in_impact_edges = frozenset({EdgeType.DEPENDS_ON})

    adj: dict[str, list[str]] = {nid: [] for nid in nodes_by_id}
    for edge in subgraph.edges:
        if edge.edge_type in out_impact_edges:
            adj.setdefault(edge.source_id, []).append(edge.target_id)
        if edge.edge_type in in_impact_edges:
            adj.setdefault(edge.target_id, []).append(edge.source_id)

    visited: set[str] = {root_id}
    queue: deque[tuple[str, int]] = deque([(root_id, 0)])
    paths_evaluated = 0

    while queue:
        curr, depth = queue.popleft()
        if depth >= max_hops:
            continue
        for nxt in sorted(set(adj.get(curr, []))):
            paths_evaluated += 1
            if nxt in visited:
                continue
            visited.add(nxt)
            queue.append((nxt, depth + 1))

    impacted_ids = sorted(visited - {root_id})
    devices: list[str] = []
    deps: list[str] = []
    users: list[str] = []
    max_crit = _extract_criticality(root_node)
    sla_critical = bool(root_node.properties.get("sla_critical", False))

    for nid in impacted_ids:
        node = nodes_by_id.get(nid)
        if node is None:
            continue
        max_crit = max(max_crit, _extract_criticality(node))
        if bool(node.properties.get("sla_critical", False)):
            sla_critical = True
        if node.label == NodeLabel.DEVICE:
            devices.append(nid)
        elif node.label == NodeLabel.INFRASTRUCTURE_DEPENDENCY:
            deps.append(nid)
        elif node.label == NodeLabel.USER:
            users.append(nid)

    dependent_asset_count = len(devices) + len(deps)
    return BlastRadiusEstimate(
        root_node_id=root_id,
        impacted_node_ids=tuple(impacted_ids),
        impacted_devices=tuple(devices),
        impacted_dependencies=tuple(deps),
        impacted_users=tuple(users),
        dependent_asset_count=dependent_asset_count,
        max_criticality=max_crit,
        sla_critical_impacted=sla_critical,
        paths_evaluated=paths_evaluated,
    )


async def find_protecting_controls(
    driver: KnowledgeGraphDriver,
    asset_id: str,
    *,
    max_hops: int = 3,
) -> list[ProtectingControl]:
    """Locate upstream firewalls, IAM boundaries, and protecting controls for `asset_id`."""
    _validate_max_hops(max_hops)
    start_id = await resolve_node_id(driver, asset_id)
    if start_id is None:
        return []

    subgraph = await driver.query_subgraph(
        start_id,
        max_hops=max_hops,
        direction="both",
        edge_types=(
            EdgeType.CONNECTED_TO,
            EdgeType.PROTECTED_BY,
            EdgeType.RUNS,
            EdgeType.DEPENDS_ON,
        ),
    )
    nodes_by_id = {n.node_id: n for n in subgraph.nodes}

    # Build control-discovery adjacency:
    # - Outgoing CONNECTED_TO and PROTECTED_BY
    # - Reverse RUNS (from Process -> hosting Device)
    adj: dict[str, list[tuple[str, GraphEdge]]] = {nid: [] for nid in nodes_by_id}
    for edge in subgraph.edges:
        if edge.edge_type in {EdgeType.CONNECTED_TO, EdgeType.PROTECTED_BY}:
            adj.setdefault(edge.source_id, []).append((edge.target_id, edge))
        elif edge.edge_type == EdgeType.RUNS:
            adj.setdefault(edge.target_id, []).append((edge.source_id, edge))

    controls_by_id: dict[str, ProtectingControl] = {}
    queue: deque[tuple[str, list[str], str | None, float]] = deque(
        [(start_id, [start_id], None, 1.0)]
    )

    while queue:
        curr_id, path, via_seg, conf = queue.popleft()
        if len(path) - 1 >= max_hops:
            continue

        for next_id, edge in sorted(adj.get(curr_id, []), key=lambda x: x[0]):
            if next_id in path:
                continue
            next_node = nodes_by_id.get(next_id)
            if next_node is None:
                continue

            next_path = [*path, next_id]
            next_conf = round(conf * edge.confidence, 6)
            next_seg = (
                next_id
                if next_node.label == NodeLabel.NETWORK_SEGMENT
                else via_seg
            )

            if edge.edge_type == EdgeType.PROTECTED_BY:
                hops = len(next_path) - 1
                existing = controls_by_id.get(next_id)
                if existing is None or hops < existing.hops_from_asset:
                    controls_by_id[next_id] = ProtectingControl(
                        control_node=next_node,
                        hops_from_asset=hops,
                        path_node_ids=tuple(next_path),
                        via_segment_id=next_seg,
                        confidence=next_conf,
                    )
            else:
                queue.append((next_id, next_path, next_seg, next_conf))

    results = list(controls_by_id.values())
    results.sort(
        key=lambda c: (c.hops_from_asset, -c.confidence, c.control_node.node_id)
    )
    return results


async def find_related_incidents(
    driver: KnowledgeGraphDriver,
    entity_id: str,
    *,
    max_hops: int = 3,
) -> list[RelatedIncidentMatch]:
    """Find historical or active `SecurityIncident` nodes connected to `entity_id`."""
    _validate_max_hops(max_hops)
    start_id = await resolve_node_id(driver, entity_id)
    if start_id is None:
        return []

    subgraph = await driver.query_subgraph(
        start_id,
        max_hops=max_hops,
        direction="both",
    )
    nodes_by_id = {n.node_id: n for n in subgraph.nodes}

    adj: dict[str, list[tuple[str, GraphEdge]]] = {nid: [] for nid in nodes_by_id}
    for edge in subgraph.edges:
        adj.setdefault(edge.source_id, []).append((edge.target_id, edge))
        adj.setdefault(edge.target_id, []).append((edge.source_id, edge))

    matches: dict[str, RelatedIncidentMatch] = {}
    queue: deque[tuple[str, list[str], float]] = deque([(start_id, [start_id], 1.0)])
    visited_best_hops: dict[str, int] = {start_id: 0}

    while queue:
        curr_id, path, conf = queue.popleft()
        depth = len(path) - 1
        if depth >= max_hops:
            continue

        for next_id, edge in sorted(adj.get(curr_id, []), key=lambda x: x[0]):
            if next_id in path:
                continue
            next_node = nodes_by_id.get(next_id)
            if next_node is None:
                continue
            next_path = [*path, next_id]
            next_depth = depth + 1
            next_conf = round(conf * edge.confidence, 6)

            if next_node.label == NodeLabel.SECURITY_INCIDENT:
                shared = tuple(
                    nid
                    for nid in next_path[:-1]
                    if nid in nodes_by_id and nodes_by_id[nid].label in _INDICATOR_LABELS
                )
                prev = matches.get(next_id)
                if prev is None or next_depth < prev.hops_from_entity:
                    matches[next_id] = RelatedIncidentMatch(
                        incident_node=next_node,
                        hops_from_entity=next_depth,
                        connecting_path=tuple(next_path),
                        shared_indicators=shared,
                        confidence=next_conf,
                    )
                continue

            if next_depth <= visited_best_hops.get(next_id, max_hops):
                visited_best_hops[next_id] = next_depth
                queue.append((next_id, next_path, next_conf))

    results = list(matches.values())
    results.sort(
        key=lambda m: (m.hops_from_entity, -m.confidence, m.incident_node.node_id)
    )
    return results
