"""Zeek conn/dns/http/ssl log parsers and Knowledge Graph / SecurityEvent normalizers."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.actions import ActionEnvironment
from core.schemas.events import (
    AssetRef,
    IndicatorOfCompromise,
    SecurityEvent,
    TrafficDirection,
)
from core.schemas.evidence import compute_sha256, ensure_utc_datetime, validate_sha256_digest
from core.storage.asset_inventory import AssetInventory
from integrations.suricata.normalizer import is_internal_ip, resolve_device_node_for_ip
from intelligence.knowledge_graph.ontology import (
    DomainNode,
    EdgeType,
    GraphEdge,
    GraphNode,
    IPAddressNode,
    NodeLabel,
)

ZeekLogType = Literal["conn", "dns", "http", "ssl"]

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$")
_UNSPECIFIED_IP = str(ipaddress.IPv4Address(0))


class ZeekConnRecord(BaseModel):
    """Normalized Zeek `conn.log` flow metadata record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ts: datetime
    uid: str = Field(min_length=1, max_length=64)
    orig_h: str
    orig_p: int = Field(default=0, ge=0, le=65535)
    resp_h: str
    resp_p: int = Field(default=0, ge=0, le=65535)
    proto: str = "TCP"
    service: str = ""
    duration: float = Field(default=0.0, ge=0.0)
    orig_bytes: int = Field(default=0, ge=0)
    resp_bytes: int = Field(default=0, ge=0)
    conn_state: str = ""
    orig_pkts: int = Field(default=0, ge=0)
    resp_pkts: int = Field(default=0, ge=0)
    raw_payload_hash: str = ""


class ZeekDnsRecord(BaseModel):
    """Normalized Zeek `dns.log` query/answer record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ts: datetime
    uid: str = Field(min_length=1, max_length=64)
    orig_h: str
    resp_h: str
    query: str
    qtype_name: str = "A"
    rcode_name: str = "NOERROR"
    answers: tuple[str, ...] = ()
    ttls: tuple[float, ...] = ()
    raw_payload_hash: str = ""


class ZeekHttpRecord(BaseModel):
    """Normalized Zeek `http.log` transaction metadata record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ts: datetime
    uid: str = Field(min_length=1, max_length=64)
    orig_h: str
    resp_h: str
    resp_p: int = Field(default=80, ge=0, le=65535)
    method: str = "GET"
    host: str = ""
    uri: str = "/"
    user_agent: str = ""
    status_code: int | None = None
    request_body_len: int = Field(default=0, ge=0)
    response_body_len: int = Field(default=0, ge=0)
    raw_payload_hash: str = ""


class ZeekSslRecord(BaseModel):
    """Normalized Zeek `ssl.log` TLS session metadata record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ts: datetime
    uid: str = Field(min_length=1, max_length=64)
    orig_h: str
    resp_h: str
    resp_p: int = Field(default=443, ge=0, le=65535)
    server_name: str | None = None
    version: str = ""
    cipher: str = ""
    ja3: str | None = None
    ja3s: str | None = None
    subject: str = ""
    issuer: str = ""
    validation_status: str = ""
    raw_payload_hash: str = ""


class ZeekNormalizedBundle(BaseModel):
    """Normalized Zeek `SecurityEvent` paired with canonical Knowledge Graph entities."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    log_type: ZeekLogType
    event: SecurityEvent
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()


def parse_zeek_timestamp(value: Any) -> datetime:
    """Parse Zeek Unix epoch float/int or ISO-8601 timestamp into UTC datetime."""
    if isinstance(value, datetime):
        return ensure_utc_datetime(value)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        try:
            return datetime.fromtimestamp(float(raw), tz=UTC)
        except ValueError:
            pass
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        if re.search(r"[+-]\d{4}$", raw):
            raw = raw[:-2] + ":" + raw[-2:]
        try:
            parsed = datetime.fromisoformat(raw)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return ensure_utc_datetime(parsed)
        except ValueError:
            pass
    return datetime.now(UTC)


def _safe_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _safe_domain(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or _safe_ip(cleaned) is not None:
        return None
    if _DOMAIN_RE.match(cleaned):
        return cleaned
    return None


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or value == "-":
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    if value is None or value == "-":
        return default
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        return default


def _get_endpoint(raw: Mapping[str, Any], dotted: str, flat: str) -> Any:
    if dotted in raw and raw[dotted] is not None:
        return raw[dotted]
    if flat in raw and raw[flat] is not None:
        return raw[flat]
    id_block = raw.get("id")
    if isinstance(id_block, Mapping) and flat in id_block:
        return id_block[flat]
    return None


def _canonical_digest(raw: Mapping[str, Any], raw_payload_hash: str | None) -> str:
    if raw_payload_hash is not None:
        return validate_sha256_digest(raw_payload_hash)
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return compute_sha256(canonical)


def parse_conn_record(
    raw: Mapping[str, Any], *, raw_payload_hash: str | None = None
) -> ZeekConnRecord:
    """Parse a raw Zeek `conn.log` JSON record."""
    digest = _canonical_digest(raw, raw_payload_hash)
    orig_h = _safe_ip(_get_endpoint(raw, "id.orig_h", "orig_h")) or _UNSPECIFIED_IP
    resp_h = _safe_ip(_get_endpoint(raw, "id.resp_h", "resp_h")) or _UNSPECIFIED_IP
    return ZeekConnRecord(
        ts=parse_zeek_timestamp(raw.get("ts")),
        uid=str(raw.get("uid") or digest[:16]),
        orig_h=orig_h,
        orig_p=min(65535, _safe_int(_get_endpoint(raw, "id.orig_p", "orig_p"))),
        resp_h=resp_h,
        resp_p=min(65535, _safe_int(_get_endpoint(raw, "id.resp_p", "resp_p"))),
        proto=str(raw.get("proto") or "tcp").upper(),
        service=str(raw.get("service") or "").lower(),
        duration=_safe_float(raw.get("duration")),
        orig_bytes=_safe_int(raw.get("orig_bytes")),
        resp_bytes=_safe_int(raw.get("resp_bytes")),
        conn_state=str(raw.get("conn_state") or ""),
        orig_pkts=_safe_int(raw.get("orig_pkts")),
        resp_pkts=_safe_int(raw.get("resp_pkts")),
        raw_payload_hash=digest,
    )


def parse_dns_record(
    raw: Mapping[str, Any], *, raw_payload_hash: str | None = None
) -> ZeekDnsRecord:
    """Parse a raw Zeek `dns.log` JSON record."""
    digest = _canonical_digest(raw, raw_payload_hash)
    orig_h = _safe_ip(_get_endpoint(raw, "id.orig_h", "orig_h")) or _UNSPECIFIED_IP
    resp_h = _safe_ip(_get_endpoint(raw, "id.resp_h", "resp_h")) or _UNSPECIFIED_IP
    raw_answers = raw.get("answers")
    answers = (
        tuple(str(a).strip() for a in raw_answers if str(a).strip() and str(a).strip() != "-")
        if isinstance(raw_answers, list)
        else ()
    )
    raw_ttls = raw.get("TTLs", raw.get("ttls"))
    ttls = (
        tuple(_safe_float(t) for t in raw_ttls)
        if isinstance(raw_ttls, list)
        else ()
    )
    query = str(raw.get("query") or "").strip().lower().rstrip(".")
    return ZeekDnsRecord(
        ts=parse_zeek_timestamp(raw.get("ts")),
        uid=str(raw.get("uid") or digest[:16]),
        orig_h=orig_h,
        resp_h=resp_h,
        query=query,
        qtype_name=str(raw.get("qtype_name") or "A").upper(),
        rcode_name=str(raw.get("rcode_name") or "NOERROR").upper(),
        answers=answers,
        ttls=ttls,
        raw_payload_hash=digest,
    )


def parse_http_record(
    raw: Mapping[str, Any], *, raw_payload_hash: str | None = None
) -> ZeekHttpRecord:
    """Parse a raw Zeek `http.log` JSON record."""
    digest = _canonical_digest(raw, raw_payload_hash)
    orig_h = _safe_ip(_get_endpoint(raw, "id.orig_h", "orig_h")) or _UNSPECIFIED_IP
    resp_h = _safe_ip(_get_endpoint(raw, "id.resp_h", "resp_h")) or _UNSPECIFIED_IP
    status_raw = raw.get("status_code")
    status_code: int | None = None
    if status_raw is not None and status_raw != "-":
        try:
            status_code = int(status_raw)
        except (TypeError, ValueError):
            status_code = None
    return ZeekHttpRecord(
        ts=parse_zeek_timestamp(raw.get("ts")),
        uid=str(raw.get("uid") or digest[:16]),
        orig_h=orig_h,
        resp_h=resp_h,
        resp_p=min(65535, _safe_int(_get_endpoint(raw, "id.resp_p", "resp_p"), default=80)),
        method=str(raw.get("method") or "GET").upper(),
        host=str(raw.get("host") or "").strip().lower(),
        uri=str(raw.get("uri") or "/"),
        user_agent=str(raw.get("user_agent") or ""),
        status_code=status_code,
        request_body_len=_safe_int(raw.get("request_body_len")),
        response_body_len=_safe_int(raw.get("response_body_len")),
        raw_payload_hash=digest,
    )


def parse_ssl_record(
    raw: Mapping[str, Any], *, raw_payload_hash: str | None = None
) -> ZeekSslRecord:
    """Parse a raw Zeek `ssl.log` JSON record."""
    digest = _canonical_digest(raw, raw_payload_hash)
    orig_h = _safe_ip(_get_endpoint(raw, "id.orig_h", "orig_h")) or _UNSPECIFIED_IP
    resp_h = _safe_ip(_get_endpoint(raw, "id.resp_h", "resp_h")) or _UNSPECIFIED_IP
    sni = _safe_domain(raw.get("server_name"))
    ja3 = str(raw.get("ja3") or "").strip() or None
    ja3s = str(raw.get("ja3s") or "").strip() or None
    return ZeekSslRecord(
        ts=parse_zeek_timestamp(raw.get("ts")),
        uid=str(raw.get("uid") or digest[:16]),
        orig_h=orig_h,
        resp_h=resp_h,
        resp_p=min(65535, _safe_int(_get_endpoint(raw, "id.resp_p", "resp_p"), default=443)),
        server_name=sni,
        version=str(raw.get("version") or ""),
        cipher=str(raw.get("cipher") or ""),
        ja3=ja3,
        ja3s=ja3s,
        subject=str(raw.get("subject") or ""),
        issuer=str(raw.get("issuer") or ""),
        validation_status=str(raw.get("validation_status") or ""),
        raw_payload_hash=digest,
    )


def normalize_zeek_record(
    log_type: ZeekLogType,
    raw_record: Mapping[str, Any],
    *,
    raw_payload_hash: str | None = None,
    asset_inventory: AssetInventory | None = None,
    environment: ActionEnvironment = "lab",
    investigation_id: UUID | None = None,
) -> ZeekNormalizedBundle:
    """Normalize a Zeek `conn`/`dns`/`http`/`ssl` record to `SecurityEvent` + KG nodes/edges."""
    digest = _canonical_digest(raw_record, raw_payload_hash)
    nodes_map: dict[str, GraphNode] = {}
    edges_list: list[GraphEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()
    indicators: list[IndicatorOfCompromise] = []
    seen_iocs: set[tuple[str, str]] = set()
    assets: list[AssetRef] = []
    seen_assets: set[str] = set()

    def _add_node(node: GraphNode) -> None:
        nodes_map[node.node_id] = node

    def _add_edge(edge: GraphEdge) -> None:
        key = (edge.source_id, edge.edge_type.value, edge.target_id)
        if key not in seen_edges:
            seen_edges.add(key)
            edges_list.append(edge)

    def _add_ioc(
        ioc_type: Literal["ip", "domain", "url", "file_hash", "cve", "user", "process"],
        value: str,
        direction: TrafficDirection,
    ) -> None:
        key = (ioc_type, value.lower())
        if key not in seen_iocs:
            seen_iocs.add(key)
            indicators.append(
                IndicatorOfCompromise(ioc_type=ioc_type, value=value, direction=direction)
            )

    def _node_for_ip(ip_str: str, *, role: Literal["src", "dst"]) -> GraphNode:
        if is_internal_ip(ip_str):
            dev, ref = resolve_device_node_for_ip(
                ip_str, asset_inventory=asset_inventory, environment=environment
            )
            node = dev.to_graph_node()
            _add_node(node)
            if ref.asset_id not in seen_assets:
                seen_assets.add(ref.asset_id)
                assets.append(ref)
            return node
        _add_ioc("ip", ip_str, "inbound" if role == "src" else "outbound")
        node = IPAddressNode(ip=ip_str, is_internal=False).to_graph_node()
        _add_node(node)
        return node

    metadata: dict[str, Any] = {"zeek_log_type": log_type}
    if investigation_id is not None:
        metadata["investigation_id"] = str(investigation_id)

    if log_type == "conn":
        conn = parse_conn_record(raw_record, raw_payload_hash=digest)
        ts = conn.ts
        src_node = _node_for_ip(conn.orig_h, role="src")
        dst_node = _node_for_ip(conn.resp_h, role="dst")
        if src_node.node_id != dst_node.node_id:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_node.node_id,
                    source_label=src_node.label,
                    target_id=dst_node.node_id,
                    target_label=dst_node.label,
                    first_seen=ts,
                    last_seen=ts,
                    confidence=0.80,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                    properties={
                        "proto": conn.proto,
                        "resp_p": conn.resp_p,
                        "service": conn.service,
                        "orig_bytes": conn.orig_bytes,
                        "resp_bytes": conn.resp_bytes,
                        "source_integration": "zeek",
                    },
                )
            )
        title = (
            f"Zeek conn {conn.orig_h}:{conn.orig_p} -> {conn.resp_h}:{conn.resp_p}/{conn.proto}"
        )
        summary = (
            f"Zeek flow uid={conn.uid} service={conn.service or 'unknown'} "
            f"orig_bytes={conn.orig_bytes} resp_bytes={conn.resp_bytes} state={conn.conn_state}"
        )
        metadata.update(conn.model_dump(mode="json"))

    elif log_type == "dns":
        dns = parse_dns_record(raw_record, raw_payload_hash=digest)
        ts = dns.ts
        src_node = _node_for_ip(dns.orig_h, role="src")
        dom = _safe_domain(dns.query)
        if dom:
            _add_ioc("domain", dom, "outbound")
            dom_node = DomainNode(fqdn=dom, first_seen=ts).to_graph_node()
            _add_node(dom_node)
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_node.node_id,
                    source_label=src_node.label,
                    target_id=dom_node.node_id,
                    target_label=NodeLabel.DOMAIN,
                    first_seen=ts,
                    last_seen=ts,
                    confidence=0.80,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )
            for ans in dns.answers:
                ans_ip = _safe_ip(ans)
                if ans_ip is not None:
                    ip_internal = is_internal_ip(ans_ip)
                    if not ip_internal:
                        _add_ioc("ip", ans_ip, "outbound")
                    ip_node = IPAddressNode(ip=ans_ip, is_internal=ip_internal).to_graph_node()
                    _add_node(ip_node)
                    _add_edge(
                        GraphEdge(
                            edge_type=EdgeType.COMMUNICATES_WITH,
                            source_id=ip_node.node_id,
                            source_label=NodeLabel.IP_ADDRESS,
                            target_id=dom_node.node_id,
                            target_label=NodeLabel.DOMAIN,
                            first_seen=ts,
                            last_seen=ts,
                            confidence=0.80,
                            evidence_ref=digest,
                            investigation_id=investigation_id,
                        )
                    )
        title = f"Zeek DNS {dns.qtype_name} query {dns.query or 'unknown'}"
        summary = f"DNS {dns.query} -> {','.join(dns.answers) or dns.rcode_name}"
        metadata.update(dns.model_dump(mode="json"))

    elif log_type == "http":
        http = parse_http_record(raw_record, raw_payload_hash=digest)
        ts = http.ts
        src_node = _node_for_ip(http.orig_h, role="src")
        dst_node = _node_for_ip(http.resp_h, role="dst")
        if src_node.node_id != dst_node.node_id:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_node.node_id,
                    source_label=src_node.label,
                    target_id=dst_node.node_id,
                    target_label=dst_node.label,
                    first_seen=ts,
                    last_seen=ts,
                    confidence=0.80,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )
        dom = _safe_domain(http.host.split(":")[0])
        if dom:
            _add_ioc("domain", dom, "outbound")
            dom_node = DomainNode(fqdn=dom, first_seen=ts).to_graph_node()
            _add_node(dom_node)
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_node.node_id,
                    source_label=src_node.label,
                    target_id=dom_node.node_id,
                    target_label=NodeLabel.DOMAIN,
                    first_seen=ts,
                    last_seen=ts,
                    confidence=0.80,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )
        title = f"Zeek HTTP {http.method} {http.host or http.resp_h}{http.uri}"
        summary = (
            f"HTTP {http.method} {http.host}{http.uri} status={http.status_code} "
            f"req_bytes={http.request_body_len} resp_bytes={http.response_body_len}"
        )
        metadata.update(http.model_dump(mode="json"))

    else:  # ssl
        ssl = parse_ssl_record(raw_record, raw_payload_hash=digest)
        ts = ssl.ts
        src_node = _node_for_ip(ssl.orig_h, role="src")
        dst_node = _node_for_ip(ssl.resp_h, role="dst")
        if src_node.node_id != dst_node.node_id:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_node.node_id,
                    source_label=src_node.label,
                    target_id=dst_node.node_id,
                    target_label=dst_node.label,
                    first_seen=ts,
                    last_seen=ts,
                    confidence=0.80,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )
        if ssl.server_name:
            _add_ioc("domain", ssl.server_name, "outbound")
            dom_node = DomainNode(fqdn=ssl.server_name, first_seen=ts).to_graph_node()
            _add_node(dom_node)
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_node.node_id,
                    source_label=src_node.label,
                    target_id=dom_node.node_id,
                    target_label=NodeLabel.DOMAIN,
                    first_seen=ts,
                    last_seen=ts,
                    confidence=0.80,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )
            if dst_node.label == NodeLabel.IP_ADDRESS:
                _add_edge(
                    GraphEdge(
                        edge_type=EdgeType.COMMUNICATES_WITH,
                        source_id=dst_node.node_id,
                        source_label=NodeLabel.IP_ADDRESS,
                        target_id=dom_node.node_id,
                        target_label=NodeLabel.DOMAIN,
                        first_seen=ts,
                        last_seen=ts,
                        confidence=0.80,
                        evidence_ref=digest,
                        investigation_id=investigation_id,
                    )
                )
        title = f"Zeek SSL session to {ssl.server_name or ssl.resp_h}:{ssl.resp_p}"
        summary = f"SSL SNI={ssl.server_name or 'none'} JA3={ssl.ja3 or 'none'} ver={ssl.version}"
        metadata.update(ssl.model_dump(mode="json"))

    event = SecurityEvent(
        source_integration="zeek",
        event_type=f"network.zeek.{log_type}",
        title=title[:256],
        severity="info",
        raw_payload_hash=digest,
        indicators=tuple(indicators),
        assets=tuple(assets),
        occurred_at=ts,
        summary=summary[:2048],
        metadata=metadata,
    )

    return ZeekNormalizedBundle(
        log_type=log_type,
        event=event,
        nodes=tuple(nodes_map.values()),
        edges=tuple(edges_list),
    )
