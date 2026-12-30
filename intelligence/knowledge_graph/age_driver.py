"""PostgreSQL 16 + Apache AGE Cypher storage driver for the Security Knowledge Graph.

Provides:
- Strict graph-name, label, and edge-type validation preventing Cypher injection.
- Safe Cypher property map serialization and SQL `ag_catalog.cypher(...)` wrapping.
- `agtype` vertex/edge JSON decoders producing the exact same `GraphNode`, `GraphEdge`,
  and `SubgraphResult` models as `InMemoryGraphDriver`.
- Injectable `AgeQueryExecutor` (or `DatabaseManager`) for both live PostgreSQL+AGE
  deployments and deterministic unit testing.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable
from uuid import UUID

import sqlalchemy as sa

from core.schemas.evidence import ensure_utc_datetime
from core.storage.db import DatabaseManager
from intelligence.knowledge_graph.ontology import (
    MAX_GRAPH_TRAVERSAL_HOPS,
    EdgeType,
    GraphEdge,
    GraphError,
    GraphNode,
    NodeLabel,
    SubgraphResult,
    TraversalDirection,
    TypedEntityNode,
    normalize_node,
)

DEFAULT_AGE_GRAPH_NAME = "sentinel_security_graph"

_GRAPH_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,62}$")
_PROP_KEY_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")
_AGTYPE_SUFFIX_RE = re.compile(r"::(?:vertex|edge|path|numeric)\s*$")


@runtime_checkable
class AgeQueryExecutor(Protocol):
    """Minimal async executor running parameterized SQL against PostgreSQL + Apache AGE."""

    async def execute_cypher(
        self,
        graph_name: str,
        cypher: str,
        *,
        return_columns: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        """Execute an `ag_catalog.cypher(graph_name, $$ <cypher> $$)` query."""
        ...

    async def execute_ddl(self, statements: tuple[str, ...]) -> None:
        """Execute DDL statements (e.g., `CREATE EXTENSION age`, `create_graph`)."""
        ...


def validate_graph_name(graph_name: str) -> str:
    """Validate an Apache AGE graph name against a strict identifier allowlist."""
    cleaned = graph_name.strip()
    if not _GRAPH_NAME_RE.match(cleaned):
        msg = f"Invalid Apache AGE graph name: {graph_name!r}"
        raise ValueError(msg)
    return cleaned


def cypher_literal(value: Any) -> str:
    """Safely serialize a Python scalar/list/dict value into a Cypher literal."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, datetime):
        return json.dumps(ensure_utc_datetime(value).isoformat())
    if isinstance(value, UUID):
        return json.dumps(str(value))
    if isinstance(value, str):
        # Reject dollar-quote breakout sequence inside SQL $$...$$ Cypher block
        safe = value.replace("$$", "$ $")
        return json.dumps(safe)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(cypher_literal(item) for item in value) + "]"
    if isinstance(value, dict):
        return cypher_map(value)
    return json.dumps(str(value).replace("$$", "$ $"))


def cypher_map(mapping: dict[str, Any]) -> str:
    """Safely serialize a dictionary into a Cypher property map `{k: v, ...}`."""
    pairs: list[str] = []
    for key in sorted(mapping):
        key_str = str(key).strip()
        if not _PROP_KEY_RE.match(key_str):
            msg = f"Invalid Cypher property key: {key!r}"
            raise ValueError(msg)
        pairs.append(f"{key_str}: {cypher_literal(mapping[key])}")
    return "{" + ", ".join(pairs) + "}"


def parse_agtype_value(raw: Any) -> Any:
    """Parse an Apache AGE `agtype` text value (stripping `::vertex`/`::edge` suffixes)."""
    if isinstance(raw, (dict, list, int, float, bool)) or raw is None:
        return raw
    text = _AGTYPE_SUFFIX_RE.sub("", str(raw).strip())
    return json.loads(text)


def decode_age_vertex(raw: Any) -> GraphNode:
    """Decode an Apache AGE vertex payload into a canonical `GraphNode`."""
    obj = parse_agtype_value(raw)
    if not isinstance(obj, dict):
        msg = f"Unexpected AGE vertex payload: {type(obj).__name__}"
        raise GraphError(msg)
    label = NodeLabel(str(obj["label"]))
    props = dict(obj.get("properties", {}))
    node_id = str(props.pop("node_id"))
    natural_key = str(props.pop("natural_key", node_id.split(":", 1)[1]))
    return GraphNode(
        node_id=node_id,
        label=label,
        natural_key=natural_key,
        properties=props,
    )


def decode_age_edge(raw: Any) -> GraphEdge:
    """Decode an Apache AGE edge payload into a canonical `GraphEdge`."""
    obj = parse_agtype_value(raw)
    if not isinstance(obj, dict):
        msg = f"Unexpected AGE edge payload: {type(obj).__name__}"
        raise GraphError(msg)
    edge_type = EdgeType(str(obj["label"]))
    props = dict(obj.get("properties", {}))
    source_id = str(props.pop("source_id"))
    source_label = NodeLabel(str(props.pop("source_label")))
    target_id = str(props.pop("target_id"))
    target_label = NodeLabel(str(props.pop("target_label")))
    first_seen = datetime.fromisoformat(str(props.pop("first_seen"))).astimezone(UTC)
    last_seen = datetime.fromisoformat(str(props.pop("last_seen"))).astimezone(UTC)
    confidence = float(props.pop("confidence"))
    evidence_ref = str(props.pop("evidence_ref"))
    inv_raw = props.pop("investigation_id", None)
    investigation_id = UUID(str(inv_raw)) if inv_raw else None
    return GraphEdge(
        edge_type=edge_type,
        source_id=source_id,
        source_label=source_label,
        target_id=target_id,
        target_label=target_label,
        first_seen=first_seen,
        last_seen=last_seen,
        confidence=confidence,
        evidence_ref=evidence_ref,
        investigation_id=investigation_id,
        properties=props,
    )


class SqlAlchemyAgeExecutor:
    """Async SQLAlchemy executor dispatching `ag_catalog.cypher(...)` on PostgreSQL 16 + AGE."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    async def execute_ddl(self, statements: tuple[str, ...]) -> None:
        async with self._db.engine.begin() as conn:
            for stmt in statements:
                await conn.execute(sa.text(stmt))

    async def execute_cypher(
        self,
        graph_name: str,
        cypher: str,
        *,
        return_columns: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        safe_graph = validate_graph_name(graph_name)
        cols_sql = ", ".join(f"{col} agtype" for col in return_columns)
        sql = (
            f"SELECT {', '.join(return_columns)} "  # noqa: S608
            f"FROM ag_catalog.cypher('{safe_graph}', $$ {cypher} $$) AS ({cols_sql});"
        )
        async with self._db.engine.begin() as conn:
            await conn.execute(sa.text('SET LOCAL search_path = ag_catalog, "$user", public;'))
            rows = (await conn.execute(sa.text(sql))).mappings().all()
            return [dict(row) for row in rows]


class ApacheAGEGraphDriver:
    """Apache AGE `KnowledgeGraphDriver` generating injection-safe Cypher on PostgreSQL 16."""

    def __init__(
        self,
        *,
        executor: AgeQueryExecutor | None = None,
        db: DatabaseManager | None = None,
        graph_name: str = DEFAULT_AGE_GRAPH_NAME,
    ) -> None:
        self._graph_name = validate_graph_name(graph_name)
        if executor is not None:
            self._executor: AgeQueryExecutor | None = executor
        elif db is not None:
            self._executor = SqlAlchemyAgeExecutor(db)
        else:
            self._executor = None

    @property
    def graph_name(self) -> str:
        return self._graph_name

    def _require_executor(self) -> AgeQueryExecutor:
        if self._executor is None:
            msg = "ApacheAGEGraphDriver requires an AgeQueryExecutor or DatabaseManager"
            raise GraphError(msg)
        return self._executor

    def build_init_statements(self) -> tuple[str, ...]:
        """Return PostgreSQL + Apache AGE initialization DDL statements."""
        return (
            "CREATE EXTENSION IF NOT EXISTS age;",
            "LOAD 'age';",
            'SET search_path = ag_catalog, "$user", public;',
            (
                f"SELECT create_graph('{self._graph_name}') "  # noqa: S608
                "WHERE NOT EXISTS ("
                f"SELECT 1 FROM ag_catalog.ag_graph WHERE name = '{self._graph_name}'"
                ");"
            ),
        )

    async def initialize_graph(self) -> None:
        """Ensure the Apache AGE extension and graph namespace exist in PostgreSQL."""
        await self._require_executor().execute_ddl(self.build_init_statements())

    def build_upsert_node_cypher(self, node: TypedEntityNode | GraphNode) -> str:
        """Build idempotent Apache AGE Cypher `MERGE` query for a typed security entity."""
        normalized = normalize_node(node)
        props = {
            **normalized.properties,
            "node_id": normalized.node_id,
            "natural_key": normalized.natural_key,
        }
        return (
            f"MERGE (n:{normalized.label.value} {{node_id: {cypher_literal(normalized.node_id)}}}) "
            f"SET n += {cypher_map(props)} "
            "RETURN n"
        )

    def build_upsert_edge_cypher(self, edge: GraphEdge) -> str:
        """Build idempotent Apache AGE Cypher `MERGE` query for a temporal directed edge."""
        create_props = {
            **edge.properties,
            "source_id": edge.source_id,
            "source_label": edge.source_label.value,
            "target_id": edge.target_id,
            "target_label": edge.target_label.value,
            "first_seen": edge.first_seen,
            "last_seen": edge.last_seen,
            "confidence": edge.confidence,
            "evidence_ref": edge.evidence_ref,
            "investigation_id": str(edge.investigation_id) if edge.investigation_id else None,
        }
        fs_lit = cypher_literal(edge.first_seen)
        ls_lit = cypher_literal(edge.last_seen)
        conf_lit = cypher_literal(edge.confidence)
        return (
            f"MATCH (a:{edge.source_label.value} {{node_id: {cypher_literal(edge.source_id)}}}), "
            f"(b:{edge.target_label.value} {{node_id: {cypher_literal(edge.target_id)}}}) "
            f"MERGE (a)-[r:{edge.edge_type.value}]->(b) "
            f"ON CREATE SET r = {cypher_map(create_props)} "
            "ON MATCH SET "
            f"r.first_seen = CASE WHEN r.first_seen < {fs_lit} "
            f"THEN r.first_seen ELSE {fs_lit} END, "
            f"r.last_seen = CASE WHEN r.last_seen > {ls_lit} "
            f"THEN r.last_seen ELSE {ls_lit} END, "
            f"r.confidence = CASE WHEN r.confidence > {conf_lit} "
            f"THEN r.confidence ELSE {conf_lit} END "
            "RETURN r"
        )

    def build_subgraph_cypher(
        self,
        center_node_id: str,
        *,
        max_hops: int = 2,
        direction: TraversalDirection = "both",
        edge_types: Iterable[EdgeType] | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> str:
        """Build bounded time-windowed Apache AGE subgraph traversal Cypher query."""
        if max_hops < 0 or max_hops > MAX_GRAPH_TRAVERSAL_HOPS:
            msg = f"max_hops must be in 0..{MAX_GRAPH_TRAVERSAL_HOPS}, got {max_hops}"
            raise ValueError(msg)

        type_clause = ""
        if edge_types is not None:
            names = [et.value for et in edge_types]
            if names:
                type_clause = ":" + "|".join(names)

        hop_spec = f"*1..{max_hops}" if max_hops > 0 else "*0..0"
        if direction == "out":
            rel_pattern = f"-[r{type_clause}{hop_spec}]->"
        elif direction == "in":
            rel_pattern = f"<-[r{type_clause}{hop_spec}]-"
        else:
            rel_pattern = f"-[r{type_clause}{hop_spec}]-"

        where_parts: list[str] = []
        if since is not None:
            since_lit = cypher_literal(ensure_utc_datetime(since))
            where_parts.append(f"ALL(rel IN relationships(p) WHERE rel.last_seen >= {since_lit})")
        if until is not None:
            until_lit = cypher_literal(ensure_utc_datetime(until))
            where_parts.append(f"ALL(rel IN relationships(p) WHERE rel.first_seen <= {until_lit})")

        where_sql = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""
        return (
            f"MATCH p = (c {{node_id: {cypher_literal(center_node_id)}}}){rel_pattern}(m)"
            f"{where_sql} "
            "RETURN nodes(p) AS path_nodes, relationships(p) AS path_edges"
        )

    async def upsert_node(self, node: TypedEntityNode | GraphNode) -> GraphNode:
        cypher = self.build_upsert_node_cypher(node)
        rows = await self._require_executor().execute_cypher(
            self._graph_name, cypher, return_columns=("n",)
        )
        if not rows:
            return normalize_node(node)
        return decode_age_vertex(rows[0]["n"])

    async def get_node(self, node_id: str) -> GraphNode | None:
        cypher = f"MATCH (n {{node_id: {cypher_literal(node_id)}}}) RETURN n LIMIT 1"
        rows = await self._require_executor().execute_cypher(
            self._graph_name, cypher, return_columns=("n",)
        )
        if not rows:
            return None
        return decode_age_vertex(rows[0]["n"])

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        cypher = self.build_upsert_edge_cypher(edge)
        rows = await self._require_executor().execute_cypher(
            self._graph_name, cypher, return_columns=("r",)
        )
        if not rows:
            msg = (
                f"Failed to upsert edge {edge.edge_type.value}: "
                f"endpoints ({edge.source_id}, {edge.target_id}) not found"
            )
            raise GraphError(msg)
        return decode_age_edge(rows[0]["r"])

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[GraphEdge]:
        src_clause = f"{{node_id: {cypher_literal(source_id)}}}" if source_id else ""
        dst_clause = f"{{node_id: {cypher_literal(target_id)}}}" if target_id else ""
        rel_type = f":{edge_type.value}" if edge_type else ""
        where_parts: list[str] = []
        if since is not None:
            where_parts.append(f"r.last_seen >= {cypher_literal(ensure_utc_datetime(since))}")
        if until is not None:
            where_parts.append(f"r.first_seen <= {cypher_literal(ensure_utc_datetime(until))}")
        where_sql = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""
        cypher = f"MATCH (a {src_clause})-[r{rel_type}]->(b {dst_clause}){where_sql} RETURN r"
        rows = await self._require_executor().execute_cypher(
            self._graph_name, cypher, return_columns=("r",)
        )
        return [decode_age_edge(row["r"]) for row in rows]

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
        cypher = self.build_subgraph_cypher(
            center_node_id,
            max_hops=max_hops,
            direction=direction,
            edge_types=edge_types,
            since=since,
            until=until,
        )
        rows = await self._require_executor().execute_cypher(
            self._graph_name,
            cypher,
            return_columns=("path_nodes", "path_edges"),
        )
        nodes_map: dict[str, GraphNode] = {}
        edges_map: dict[tuple[str, EdgeType, str], GraphEdge] = {}
        for row in rows:
            for raw_node in parse_agtype_value(row.get("path_nodes", [])):
                decoded_node = decode_age_vertex(raw_node)
                nodes_map[decoded_node.node_id] = decoded_node
            for raw_edge in parse_agtype_value(row.get("path_edges", [])):
                decoded_edge = decode_age_edge(raw_edge)
                edges_map[decoded_edge.edge_key] = decoded_edge

        return SubgraphResult(
            center_node_id=center_node_id,
            nodes=tuple(nodes_map[nid] for nid in sorted(nodes_map)),
            edges=tuple(
                edges_map[k]
                for k in sorted(edges_map, key=lambda item: (item[0], item[1].value, item[2]))
            ),
        )

    async def node_count(self) -> int:
        rows = await self._require_executor().execute_cypher(
            self._graph_name, "MATCH (n) RETURN count(n) AS total", return_columns=("total",)
        )
        return int(parse_agtype_value(rows[0]["total"])) if rows else 0

    async def edge_count(self) -> int:
        rows = await self._require_executor().execute_cypher(
            self._graph_name,
            "MATCH ()-[r]->() RETURN count(r) AS total",
            return_columns=("total",),
        )
        return int(parse_agtype_value(rows[0]["total"])) if rows else 0
