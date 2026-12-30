"""Portable deterministic in-memory Security Knowledge Graph driver."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from core.schemas.evidence import ensure_utc_datetime
from intelligence.knowledge_graph.ontology import (
    MAX_GRAPH_TRAVERSAL_HOPS,
    EdgeType,
    GraphEdge,
    GraphEndpointNotFoundError,
    GraphNode,
    NodeLabel,
    SubgraphResult,
    TraversalDirection,
    TypedEntityNode,
    normalize_node,
)


def edge_matches_time_window(
    edge: GraphEdge,
    *,
    since: datetime | None,
    until: datetime | None,
) -> bool:
    """Return True iff the edge's `[first_seen, last_seen]` overlaps `[since, until]`."""
    if since is not None and edge.last_seen < ensure_utc_datetime(since):
        return False
    if until is not None and edge.first_seen > ensure_utc_datetime(until):
        return False
    return True


def merge_edge_records(existing: GraphEdge, incoming: GraphEdge) -> GraphEdge:
    """Idempotently merge two observations of the same directed edge."""
    merged_props: dict[str, Any] = {**existing.properties, **incoming.properties}
    refs: list[str] = []
    for candidate in (
        existing.evidence_ref,
        *(existing.properties.get("evidence_refs", [])),
        incoming.evidence_ref,
        *(incoming.properties.get("evidence_refs", [])),
    ):
        if isinstance(candidate, str) and candidate not in refs:
            refs.append(candidate)
    merged_props["evidence_refs"] = refs

    return existing.model_copy(
        update={
            "first_seen": min(existing.first_seen, incoming.first_seen),
            "last_seen": max(existing.last_seen, incoming.last_seen),
            "confidence": max(existing.confidence, incoming.confidence),
            "investigation_id": incoming.investigation_id or existing.investigation_id,
            "properties": merged_props,
        }
    )


class InMemoryGraphDriver:
    """Isomorphic in-memory `KnowledgeGraphDriver` for portable local and CI graph tests."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._edges: dict[tuple[str, EdgeType, str], GraphEdge] = {}
        self._out_adj: dict[str, set[tuple[str, EdgeType, str]]] = {}
        self._in_adj: dict[str, set[tuple[str, EdgeType, str]]] = {}

    async def upsert_node(self, node: TypedEntityNode | GraphNode) -> GraphNode:
        """Idempotently insert or merge a vertex keyed by `node_id`."""
        normalized = normalize_node(node)
        existing = self._nodes.get(normalized.node_id)
        if existing is not None:
            merged_props = dict(existing.properties)
            for key, val in normalized.properties.items():
                if val is not None and val != "" and val != () and val != []:
                    merged_props[key] = val
            normalized = existing.model_copy(update={"properties": merged_props})

        self._nodes[normalized.node_id] = normalized
        self._out_adj.setdefault(normalized.node_id, set())
        self._in_adj.setdefault(normalized.node_id, set())
        return normalized

    async def get_node(self, node_id: str) -> GraphNode | None:
        """Fetch a node by canonical `node_id`, or None if absent."""
        return self._nodes.get(node_id)

    async def list_nodes(self, *, label: NodeLabel | None = None) -> list[GraphNode]:
        """List all stored nodes sorted by `node_id`, optionally filtered by `NodeLabel`."""
        return [
            self._nodes[nid]
            for nid in sorted(self._nodes)
            if label is None or self._nodes[nid].label == label
        ]

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        """Idempotently insert or merge a directed edge after verifying both endpoints exist."""
        src_node = self._nodes.get(edge.source_id)
        dst_node = self._nodes.get(edge.target_id)
        if src_node is None:
            msg = f"Cannot upsert edge {edge.edge_type.value}: missing source {edge.source_id!r}"
            raise GraphEndpointNotFoundError(msg)
        if dst_node is None:
            msg = f"Cannot upsert edge {edge.edge_type.value}: missing target {edge.target_id!r}"
            raise GraphEndpointNotFoundError(msg)

        key = edge.edge_key
        existing = self._edges.get(key)
        stored = merge_edge_records(existing, edge) if existing is not None else edge

        self._edges[key] = stored
        self._out_adj.setdefault(edge.source_id, set()).add(key)
        self._in_adj.setdefault(edge.target_id, set()).add(key)
        return stored

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[GraphEdge]:
        """Query edges filtered by endpoints, edge type, and temporal overlap."""
        if source_id is not None:
            keys = self._out_adj.get(source_id, set())
            candidates = [self._edges[k] for k in keys]
        elif target_id is not None:
            keys = self._in_adj.get(target_id, set())
            candidates = [self._edges[k] for k in keys]
        else:
            candidates = list(self._edges.values())

        matched = [
            edge
            for edge in candidates
            if (source_id is None or edge.source_id == source_id)
            and (target_id is None or edge.target_id == target_id)
            and (edge_type is None or edge.edge_type == edge_type)
            and edge_matches_time_window(edge, since=since, until=until)
        ]
        matched.sort(key=lambda e: (e.source_id, e.edge_type.value, e.target_id))
        return matched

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
        """Run bounded time-windowed BFS around `center_node_id` (`1 <= max_hops <= 5`)."""
        if max_hops < 0 or max_hops > MAX_GRAPH_TRAVERSAL_HOPS:
            msg = f"max_hops must be in 0..{MAX_GRAPH_TRAVERSAL_HOPS}, got {max_hops}"
            raise ValueError(msg)

        center = self._nodes.get(center_node_id)
        if center is None:
            return SubgraphResult(center_node_id=center_node_id)

        allowed_types = set(edge_types) if edge_types is not None else None
        visited_nodes: dict[str, GraphNode] = {center.node_id: center}
        collected_edges: dict[tuple[str, EdgeType, str], GraphEdge] = {}

        queue: deque[tuple[str, int]] = deque([(center.node_id, 0)])
        while queue:
            current_id, depth = queue.popleft()
            if depth >= max_hops:
                continue

            candidate_keys: set[tuple[str, EdgeType, str]] = set()
            if direction in {"out", "both"}:
                candidate_keys.update(self._out_adj.get(current_id, set()))
            if direction in {"in", "both"}:
                candidate_keys.update(self._in_adj.get(current_id, set()))

            for key in sorted(candidate_keys, key=lambda k: (k[0], k[1].value, k[2])):
                edge = self._edges[key]
                if allowed_types is not None and edge.edge_type not in allowed_types:
                    continue
                if not edge_matches_time_window(edge, since=since, until=until):
                    continue

                collected_edges[key] = edge
                neighbor_id = edge.target_id if edge.source_id == current_id else edge.source_id
                if neighbor_id not in visited_nodes:
                    neighbor = self._nodes.get(neighbor_id)
                    if neighbor is not None:
                        visited_nodes[neighbor_id] = neighbor
                        queue.append((neighbor_id, depth + 1))

        return SubgraphResult(
            center_node_id=center_node_id,
            nodes=tuple(visited_nodes[nid] for nid in sorted(visited_nodes)),
            edges=tuple(
                collected_edges[k]
                for k in sorted(collected_edges, key=lambda item: (item[0], item[1].value, item[2]))
            ),
        )

    async def node_count(self) -> int:
        return len(self._nodes)

    async def edge_count(self) -> int:
        return len(self._edges)
