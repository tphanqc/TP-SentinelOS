"""Suricata EVE JSON normalizer into canonical SecurityEvent & Knowledge Graph entities."""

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
    EventSeverity,
    IndicatorOfCompromise,
    SecurityEvent,
    TrafficDirection,
)
from core.schemas.evidence import compute_sha256, ensure_utc_datetime, validate_sha256_digest
from core.storage.asset_inventory import AssetInventory
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    DomainNode,
    EdgeType,
    GraphEdge,
    GraphNode,
    IPAddressNode,
    NodeLabel,
)

_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$")

_INTERNAL_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

SuricataEveType = Literal["alert", "flow", "dns", "tls", "other"]


class FiveTuple(BaseModel):
    """Canonical network 5-tuple extracted from Suricata EVE records."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dest_ip: str | None = None
    dest_port: int | None = Field(default=None, ge=0, le=65535)
    proto: str = ""


class SuricataNormalizedBundle(BaseModel):
    """Normalized Suricata EVE `SecurityEvent`, metadata, and Knowledge Graph entities."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    eve_type: SuricataEveType
    event: SecurityEvent
    five_tuple: FiveTuple
    signature_id: int | None = None
    signature: str = ""
    category: str = ""
    sni: str | None = None
    ja3: str | None = None
    ja3s: str | None = None
    dns_rrname: str | None = None
    dns_answers: tuple[str, ...] = ()
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()


def is_internal_ip(ip_str: str) -> bool:
    """Return True if `ip_str` belongs to RFC1918, CGNAT, loopback, link-local, or ULA ranges."""
    addr = ipaddress.ip_address(ip_str)
    return any(addr in net for net in _INTERNAL_NETS)


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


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


def _safe_port(value: Any) -> int | None:
    if value is None:
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _safe_domain(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or _safe_ip(cleaned) is not None:
        return None
    if _DOMAIN_RE.match(cleaned):
        return cleaned
    return None


def parse_eve_timestamp(value: Any) -> datetime:
    """Parse Suricata EVE ISO-8601 timestamps (including `+0000` offsets) into UTC datetime."""
    if isinstance(value, datetime):
        return ensure_utc_datetime(value)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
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


def map_suricata_severity(
    eve_severity: Any,
    *,
    metadata: Mapping[str, Any] | None = None,
) -> EventSeverity:
    """Map Suricata numeric alert severity (1=highest) and metadata to `EventSeverity`."""
    meta = metadata or {}
    sig_sev = meta.get("signature_severity")
    if isinstance(sig_sev, list) and sig_sev:
        first = str(sig_sev[0]).lower()
        if first == "critical":
            return "critical"
    elif isinstance(sig_sev, str) and sig_sev.lower() == "critical":
        return "critical"

    try:
        num = int(eve_severity)
    except (TypeError, ValueError):
        return "info"

    if num <= 0:
        return "critical"
    if num == 1:
        return "high"
    if num == 2:
        return "medium"
    if num == 3:
        return "low"
    return "info"


def resolve_device_node_for_ip(
    ip_str: str,
    *,
    asset_inventory: AssetInventory | None,
    environment: ActionEnvironment,
) -> tuple[DeviceNode, AssetRef]:
    """Resolve an internal IP into a canonical `DeviceNode` and `AssetRef`.

    Uses `AssetInventory.find_by_ip()` when available so Suricata, Zeek, and Wazuh
    correlate seamlessly onto identical `Device:<asset_id>` nodes.
    """
    if asset_inventory is not None:
        matches = asset_inventory.find_by_ip(ip_str)
        # Prefer host/server/firewall records over generic subnet records
        host_matches = [m for m in matches if m.kind in {"host", "server", "firewall"}]
        chosen = host_matches[0] if host_matches else (matches[0] if matches else None)
        if chosen is not None and chosen.kind != "subnet":
            asset_type: Literal["host", "server", "firewall"] = (
                "server"
                if chosen.kind == "server"
                else ("firewall" if chosen.kind == "firewall" else "host")
            )
            device = DeviceNode(
                asset_id=chosen.asset_id,
                hostname=chosen.hostname or chosen.name,
                ip_addresses=chosen.ip_addresses or (ip_str,),
                environment=chosen.environment,
                criticality=chosen.criticality_score,
            )
            ref = AssetRef(
                asset_id=chosen.asset_id,
                asset_type=asset_type,
                hostname=chosen.hostname or chosen.name,
                ip_address=ip_str,
                environment=chosen.environment,
            )
            return device, ref

    fallback_id = f"host-{ip_str}"
    device = DeviceNode(
        asset_id=fallback_id,
        hostname=fallback_id,
        ip_addresses=(ip_str,),
        environment=environment,
    )
    ref = AssetRef(
        asset_id=fallback_id,
        asset_type="host",
        hostname=fallback_id,
        ip_address=ip_str,
        environment=environment,
    )
    return device, ref


def _extract_dns_answers(dns_map: Mapping[str, Any]) -> tuple[str, ...]:
    answers: list[str] = []
    raw_answers = dns_map.get("answers")
    if isinstance(raw_answers, list):
        for entry in raw_answers:
            if isinstance(entry, Mapping):
                rdata = entry.get("rdata")
                if isinstance(rdata, str) and rdata.strip() and rdata.strip() not in answers:
                    answers.append(rdata.strip())
    grouped = dns_map.get("grouped")
    if isinstance(grouped, Mapping):
        for rtype in ("A", "AAAA", "CNAME"):
            vals = grouped.get(rtype)
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, str) and item.strip() and item.strip() not in answers:
                        answers.append(item.strip())
    rdata_top = dns_map.get("rdata")
    if isinstance(rdata_top, str) and rdata_top.strip() and rdata_top.strip() not in answers:
        answers.append(rdata_top.strip())
    return tuple(answers)


def _extract_mitre(alert_map: Mapping[str, Any], signature: str) -> tuple[str, ...]:
    found: list[str] = []
    meta = _as_mapping(alert_map.get("metadata"))
    for key in ("mitre_technique_id", "attack_technique", "mitre_tactic_id"):
        raw = meta.get(key)
        values = raw if isinstance(raw, list) else ([raw] if isinstance(raw, str) else [])
        for val in values:
            if isinstance(val, str):
                for match in _MITRE_RE.findall(val.upper()):
                    if match not in found:
                        found.append(match)
    for match in _MITRE_RE.findall(signature.upper()):
        if match not in found:
            found.append(match)
    return tuple(found)


def normalize_eve_record(
    raw_record: Mapping[str, Any],
    *,
    raw_payload_hash: str | None = None,
    asset_inventory: AssetInventory | None = None,
    environment: ActionEnvironment = "lab",
    investigation_id: UUID | None = None,
) -> SuricataNormalizedBundle:
    """Normalize a Suricata EVE JSON record (`alert`, `flow`, `dns`, `tls`) into `SecurityEvent`."""
    if raw_payload_hash is not None:
        digest = validate_sha256_digest(raw_payload_hash)
    else:
        canonical = json.dumps(raw_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = compute_sha256(canonical)

    eve_type_map: dict[str, SuricataEveType] = {
        "alert": "alert",
        "flow": "flow",
        "dns": "dns",
        "tls": "tls",
    }
    raw_eve_type = str(raw_record.get("event_type") or "other").strip().lower()
    eve_type: SuricataEveType = eve_type_map.get(raw_eve_type, "other")

    occurred_at = parse_eve_timestamp(raw_record.get("timestamp"))
    src_ip = _safe_ip(raw_record.get("src_ip"))
    dest_ip = _safe_ip(raw_record.get("dest_ip"))
    src_port = _safe_port(raw_record.get("src_port"))
    dest_port = _safe_port(raw_record.get("dest_port"))
    proto = str(raw_record.get("proto") or "").strip().upper()
    five_tuple = FiveTuple(
        src_ip=src_ip,
        src_port=src_port,
        dest_ip=dest_ip,
        dest_port=dest_port,
        proto=proto,
    )

    alert_map = _as_mapping(raw_record.get("alert"))
    tls_map = _as_mapping(raw_record.get("tls"))
    dns_map = _as_mapping(raw_record.get("dns"))
    flow_map = _as_mapping(raw_record.get("flow"))

    # Alert signature fields
    signature_id: int | None = None
    if alert_map.get("signature_id") is not None:
        try:
            signature_id = int(alert_map["signature_id"])
        except (TypeError, ValueError):
            signature_id = None
    signature = str(alert_map.get("signature") or "").strip()
    category = str(alert_map.get("category") or "").strip()
    alert_meta = _as_mapping(alert_map.get("metadata"))
    mitre_techniques = _extract_mitre(alert_map, signature)

    # TLS SNI & JA3/JA3S
    sni = _safe_domain(tls_map.get("sni"))
    ja3_map = _as_mapping(tls_map.get("ja3"))
    ja3s_map = _as_mapping(tls_map.get("ja3s"))
    ja3 = str(ja3_map.get("hash") or tls_map.get("ja3_hash") or "").strip() or None
    ja3s = str(ja3s_map.get("hash") or tls_map.get("ja3s_hash") or "").strip() or None

    # DNS query & answers
    dns_rrname = _safe_domain(dns_map.get("rrname"))
    dns_answers = _extract_dns_answers(dns_map)

    # Determine severity, title, summary
    if eve_type == "alert":
        severity = map_suricata_severity(alert_map.get("severity"), metadata=alert_meta)
        title = signature or f"Suricata alert SID {signature_id or 'unknown'}"
        summary = (
            f"Suricata alert [{category or 'IDS'}] {title} "
            f"({src_ip or '?'}:{src_port or 0} -> {dest_ip or '?'}:{dest_port or 0}/{proto or '?'})"
        )
        confidence = 0.85 if severity in {"high", "critical"} else 0.75
    elif eve_type == "tls":
        severity = "info"
        title = f"Suricata TLS session to {sni or dest_ip or 'unknown'}"
        summary = (
            f"TLS SNI={sni or 'none'} JA3={ja3 or 'none'} "
            f"dst={dest_ip or '?'}:{dest_port or 0}"
        )
        confidence = 0.70
    elif eve_type == "dns":
        severity = "info"
        title = f"Suricata DNS {dns_map.get('type', 'query')} for {dns_rrname or 'unknown'}"
        summary = (
            f"DNS {dns_map.get('type', 'query')} {dns_rrname or '?'} "
            f"answers={','.join(dns_answers) or 'none'}"
        )
        confidence = 0.75
    elif eve_type == "flow":
        severity = "info"
        title = (
            f"Suricata flow {src_ip or '?'}:{src_port or 0} -> "
            f"{dest_ip or '?'}:{dest_port or 0}/{proto or '?'}"
        )
        summary = (
            f"Flow bytes_toserver={flow_map.get('bytes_toserver', 0)} "
            f"bytes_toclient={flow_map.get('bytes_toclient', 0)} "
            f"state={flow_map.get('state', '')}"
        )
        confidence = 0.70
    else:
        severity = "info"
        title = f"Suricata EVE {raw_eve_type} event"
        summary = title
        confidence = 0.65

    # Traffic direction classification
    src_internal = is_internal_ip(src_ip) if src_ip else False
    dst_internal = is_internal_ip(dest_ip) if dest_ip else False
    if src_internal and not dst_internal:
        direction: TrafficDirection = "outbound"
    elif not src_internal and dst_internal:
        direction = "inbound"
    elif src_internal and dst_internal:
        direction = "lateral"
    else:
        direction = "unknown"

    # Build IOCs, AssetRefs, and Knowledge Graph nodes/edges
    indicators: list[IndicatorOfCompromise] = []
    seen_iocs: set[tuple[str, str]] = set()
    assets: list[AssetRef] = []
    seen_assets: set[str] = set()
    nodes_map: dict[str, GraphNode] = {}
    edges_list: list[GraphEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_ioc(
        ioc_type: Literal["ip", "domain", "url", "file_hash", "cve", "user", "process"],
        value: str,
        ioc_dir: TrafficDirection,
    ) -> None:
        key = (ioc_type, value.lower())
        if key not in seen_iocs:
            seen_iocs.add(key)
            indicators.append(
                IndicatorOfCompromise(ioc_type=ioc_type, value=value, direction=ioc_dir)
            )

    def _add_node(node: GraphNode) -> None:
        nodes_map[node.node_id] = node

    def _add_edge(edge: GraphEdge) -> None:
        key = (edge.source_id, edge.edge_type.value, edge.target_id)
        if key not in seen_edges:
            seen_edges.add(key)
            edges_list.append(edge)

    src_graph_node: GraphNode | None = None
    dst_graph_node: GraphNode | None = None

    if src_ip:
        if src_internal:
            dev, ref = resolve_device_node_for_ip(
                src_ip, asset_inventory=asset_inventory, environment=environment
            )
            src_graph_node = dev.to_graph_node()
            _add_node(src_graph_node)
            if ref.asset_id not in seen_assets:
                seen_assets.add(ref.asset_id)
                assets.append(ref)
        else:
            _add_ioc("ip", src_ip, "inbound")
            src_graph_node = IPAddressNode(ip=src_ip, is_internal=False).to_graph_node()
            _add_node(src_graph_node)

    if dest_ip:
        if dst_internal:
            dev, ref = resolve_device_node_for_ip(
                dest_ip, asset_inventory=asset_inventory, environment=environment
            )
            dst_graph_node = dev.to_graph_node()
            _add_node(dst_graph_node)
            if ref.asset_id not in seen_assets:
                seen_assets.add(ref.asset_id)
                assets.append(ref)
        else:
            _add_ioc("ip", dest_ip, "outbound")
            dst_graph_node = IPAddressNode(ip=dest_ip, is_internal=False).to_graph_node()
            _add_node(dst_graph_node)

    if src_graph_node is not None and dst_graph_node is not None:
        if src_graph_node.node_id != dst_graph_node.node_id:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_graph_node.node_id,
                    source_label=src_graph_node.label,
                    target_id=dst_graph_node.node_id,
                    target_label=dst_graph_node.label,
                    first_seen=occurred_at,
                    last_seen=occurred_at,
                    confidence=confidence,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                    properties={
                        "proto": proto,
                        "dest_port": dest_port,
                        "source_integration": "suricata",
                    },
                )
            )

    # Link domains (TLS SNI & DNS rrname)
    for dom in dict.fromkeys(d for d in (sni, dns_rrname) if d is not None):
        _add_ioc("domain", dom, direction)
        dom_node = DomainNode(fqdn=dom, first_seen=occurred_at).to_graph_node()
        _add_node(dom_node)
        if src_graph_node is not None:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=src_graph_node.node_id,
                    source_label=src_graph_node.label,
                    target_id=dom_node.node_id,
                    target_label=NodeLabel.DOMAIN,
                    first_seen=occurred_at,
                    last_seen=occurred_at,
                    confidence=confidence,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )
        if dst_graph_node is not None and dst_graph_node.label == NodeLabel.IP_ADDRESS:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.COMMUNICATES_WITH,
                    source_id=dst_graph_node.node_id,
                    source_label=NodeLabel.IP_ADDRESS,
                    target_id=dom_node.node_id,
                    target_label=NodeLabel.DOMAIN,
                    first_seen=occurred_at,
                    last_seen=occurred_at,
                    confidence=confidence,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )

    # Link DNS IP answers to the queried domain
    if dns_rrname and dns_answers:
        dom_node = DomainNode(fqdn=dns_rrname, first_seen=occurred_at).to_graph_node()
        _add_node(dom_node)
        for ans in dns_answers:
            ans_ip = _safe_ip(ans)
            if ans_ip is not None:
                _add_ioc("ip", ans_ip, "outbound" if not is_internal_ip(ans_ip) else "lateral")
                ip_node = IPAddressNode(
                    ip=ans_ip, is_internal=is_internal_ip(ans_ip)
                ).to_graph_node()
                _add_node(ip_node)
                _add_edge(
                    GraphEdge(
                        edge_type=EdgeType.COMMUNICATES_WITH,
                        source_id=ip_node.node_id,
                        source_label=NodeLabel.IP_ADDRESS,
                        target_id=dom_node.node_id,
                        target_label=NodeLabel.DOMAIN,
                        first_seen=occurred_at,
                        last_seen=occurred_at,
                        confidence=confidence,
                        evidence_ref=digest,
                        investigation_id=investigation_id,
                    )
                )

    metadata_out: dict[str, Any] = {
        "eve_type": eve_type,
        "flow_id": raw_record.get("flow_id"),
        "in_iface": raw_record.get("in_iface"),
        "app_proto": raw_record.get("app_proto"),
        "five_tuple": five_tuple.model_dump(mode="json"),
        "direction": direction,
    }
    if signature_id is not None:
        metadata_out["signature_id"] = signature_id
        metadata_out["signature"] = signature
        metadata_out["category"] = category
        metadata_out["action"] = alert_map.get("action")
    if sni:
        metadata_out["tls_sni"] = sni
    if ja3:
        metadata_out["ja3"] = ja3
    if ja3s:
        metadata_out["ja3s"] = ja3s
    if dns_rrname:
        metadata_out["dns_rrname"] = dns_rrname
        metadata_out["dns_answers"] = list(dns_answers)
    if flow_map:
        metadata_out["bytes_toserver"] = flow_map.get("bytes_toserver", 0)
        metadata_out["bytes_toclient"] = flow_map.get("bytes_toclient", 0)
    if investigation_id is not None:
        metadata_out["investigation_id"] = str(investigation_id)

    event = SecurityEvent(
        source_integration="suricata",
        event_type=f"network.ids.{eve_type}",
        title=title[:256],
        severity=severity,
        raw_payload_hash=digest,
        indicators=tuple(indicators),
        assets=tuple(assets),
        mitre_techniques=mitre_techniques,
        occurred_at=occurred_at,
        summary=summary[:2048],
        metadata=metadata_out,
    )

    return SuricataNormalizedBundle(
        eve_type=eve_type,
        event=event,
        five_tuple=five_tuple,
        signature_id=signature_id,
        signature=signature,
        category=category,
        sni=sni,
        ja3=ja3,
        ja3s=ja3s,
        dns_rrname=dns_rrname,
        dns_answers=dns_answers,
        nodes=tuple(nodes_map.values()),
        edges=tuple(edges_list),
    )
