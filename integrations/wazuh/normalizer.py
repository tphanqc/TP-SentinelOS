"""Wazuh SIEM/EDR alert and host telemetry normalizer into SecurityEvent & Knowledge Graph."""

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
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    DomainNode,
    EdgeType,
    GraphEdge,
    GraphNode,
    IPAddressNode,
    NodeLabel,
    ProcessNode,
    UserNode,
    VulnerabilityNode,
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$")

_ELEVATED_USERS: frozenset[str] = frozenset(
    {"root", "administrator", "system", "nt authority\\system"}
)


class WazuhAgentStatus(BaseModel):
    """Normalized Wazuh agent status record from `/agents`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=256)
    ip: str | None = None
    status: str = "unknown"
    os_name: str = ""
    os_version: str = ""
    version: str = ""
    last_keep_alive: datetime | None = None
    group: tuple[str, ...] = ()


class WazuhVulnerabilityRecord(BaseModel):
    """Normalized host vulnerability entry from `/vulnerability/{agent_id}`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cve: str = Field(min_length=1, max_length=32)
    severity: EventSeverity = "medium"
    cvss_score: float = Field(default=5.0, ge=0.0, le=10.0)
    package_name: str = ""
    package_version: str = ""
    title: str = ""
    status: str = "VALID"


class WazuhPackageRecord(BaseModel):
    """Normalized installed host software package from `/syscollector/{agent_id}/packages`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=256)
    version: str = ""
    architecture: str = ""
    vendor: str = ""
    format: str = ""


class WazuhProcessRecord(BaseModel):
    """Normalized running host process from `/syscollector/{agent_id}/processes`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    pid: int = Field(ge=0)
    ppid: int | None = Field(default=None, ge=0)
    name: str = Field(min_length=1, max_length=256)
    cmdline: str = ""
    user: str = ""
    state: str = ""
    start_time: int | None = None


class WazuhFimEvent(BaseModel):
    """Normalized File Integrity Monitoring (syscheck) entry from `/syscheck/{agent_id}`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    file_path: str = Field(min_length=1, max_length=1024)
    event_type: str = "modified"
    sha256: str | None = None
    md5: str | None = None
    size: int | None = Field(default=None, ge=0)
    uname: str = ""
    perm: str = ""
    mtime: datetime | None = None


class WazuhNormalizedBundle(BaseModel):
    """Normalized `SecurityEvent` paired with extracted Knowledge Graph nodes & edges."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event: SecurityEvent
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()
    rule_id: str = ""
    rule_level: int = Field(default=0, ge=0, le=16)


def map_wazuh_level_to_severity(level: int) -> EventSeverity:
    """Map Wazuh rule severity level (0-15+) to canonical `EventSeverity`."""
    if level >= 14:
        return "critical"
    if level >= 11:
        return "high"
    if level >= 7:
        return "medium"
    if level >= 4:
        return "low"
    return "info"


def parse_wazuh_timestamp(value: Any) -> datetime:
    """Parse Wazuh ISO-8601 timestamp strings (including `+0000` offsets) into UTC datetime."""
    if isinstance(value, datetime):
        return ensure_utc_datetime(value)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        # Convert compact +0000 / -0500 offset to +00:00 for fromisoformat compatibility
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


def _is_internal_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return any(addr in net for net in _INTERNAL_NETS)


def _safe_domain(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or _safe_ip(cleaned) is not None:
        return None
    if _DOMAIN_RE.match(cleaned):
        return cleaned
    return None


def _safe_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = _SHA256_HEX_RE.match(value.strip())
    if not match:
        return None
    return f"sha256:{match.group(1).lower()}"


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _nested_get(mapping: Mapping[str, Any], *keys: str) -> Any:
    current: Any = mapping
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def _infer_privilege_tier(
    username: str,
    *,
    is_privilege_escalation: bool = False,
) -> Literal["standard", "elevated", "admin", "service"]:
    lowered = username.strip().lower()
    if lowered in _ELEVATED_USERS or "admin" in lowered:
        return "admin"
    if lowered.startswith(("svc_", "svc-", "service_")):
        return "elevated" if is_privilege_escalation else "service"
    if is_privilege_escalation:
        return "elevated"
    return "standard"


def _classify_wazuh_event_type(
    rule: Mapping[str, Any],
    data: Mapping[str, Any],
    syscheck: Mapping[str, Any] | None,
) -> str:
    groups = {str(g).lower() for g in (rule.get("groups") or []) if isinstance(g, str)}
    desc = str(rule.get("description") or "").lower()

    if syscheck or "syscheck" in groups:
        return "endpoint.fim"
    if "vulnerability-detector" in groups or "vulnerability" in data:
        return "endpoint.vulnerability"
    if (
        "authentication_failures" in groups
        or "brute" in desc
        or "multiple authentication failures" in desc
        or ("sshd" in groups and ("failed" in desc or "brute" in desc))
    ):
        return "identity.brute_force"
    if (
        "sudo" in groups
        or "privilege_escalation" in groups
        or "privilege escalation" in desc
        or "elevation" in desc
        or ("root" in desc and "sudo" in desc)
    ):
        return "identity.privilege_escalation"
    if (
        "sysmon" in groups
        or "audit" in groups
        or "process" in desc
        or "outbound" in desc
        or "binary" in desc
        or "execution" in desc
        or "process" in data
    ):
        return "endpoint.process_execution"
    return "endpoint.alert"


def _extract_mitre_techniques(rule: Mapping[str, Any]) -> tuple[str, ...]:
    mitre = rule.get("mitre")
    if not isinstance(mitre, Mapping):
        return ()
    raw_ids = mitre.get("id")
    if isinstance(raw_ids, str):
        return (raw_ids.strip().upper(),) if raw_ids.strip() else ()
    if isinstance(raw_ids, list):
        seen: list[str] = []
        for item in raw_ids:
            if isinstance(item, str) and item.strip():
                norm = item.strip().upper()
                if norm not in seen:
                    seen.append(norm)
        return tuple(seen)
    return ()


def normalize_wazuh_alert(
    raw_alert: Mapping[str, Any],
    *,
    raw_payload_hash: str | None = None,
    environment: ActionEnvironment = "lab",
    investigation_id: UUID | None = None,
) -> WazuhNormalizedBundle:
    """Normalize a raw Wazuh JSON alert into a canonical `SecurityEvent` and KG entities."""
    if raw_payload_hash is not None:
        digest = validate_sha256_digest(raw_payload_hash)
    else:
        canonical = json.dumps(raw_alert, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = compute_sha256(canonical)

    rule = _as_mapping(raw_alert.get("rule"))
    agent = _as_mapping(raw_alert.get("agent"))
    data = _as_mapping(raw_alert.get("data"))
    raw_syscheck = raw_alert.get("syscheck")
    syscheck: Mapping[str, Any] | None = (
        raw_syscheck if isinstance(raw_syscheck, Mapping) else None
    )

    rule_id = str(rule.get("id") or "0")
    try:
        rule_level = max(0, min(16, int(rule.get("level", 0))))
    except (TypeError, ValueError):
        rule_level = 0

    severity = map_wazuh_level_to_severity(rule_level)
    occurred_at = parse_wazuh_timestamp(raw_alert.get("timestamp"))
    event_type = _classify_wazuh_event_type(rule, data, syscheck)
    mitre_techniques = _extract_mitre_techniques(rule)

    title = str(rule.get("description") or f"Wazuh rule {rule_id}").strip()[:256]
    full_log = str(raw_alert.get("full_log") or "").strip()
    summary = full_log[:2048] if full_log else title

    # Agent / host asset
    agent_id = str(agent.get("id") or "unknown").strip()
    agent_name = str(agent.get("name") or agent_id).strip()
    agent_ip = _safe_ip(agent.get("ip"))

    assets: list[AssetRef] = []
    if agent_name:
        assets.append(
            AssetRef(
                asset_id=agent_name,
                asset_type="server" if "prod" in agent_name.lower() else "host",
                hostname=agent_name,
                ip_address=agent_ip,
                environment=environment,
            )
        )

    # Extract IOCs and KG entities
    indicators: list[IndicatorOfCompromise] = []
    seen_iocs: set[tuple[str, str]] = set()

    def _add_ioc(
        ioc_type: Literal["ip", "domain", "url", "file_hash", "cve", "user", "process"],
        value: str,
        direction: TrafficDirection = "unknown",
    ) -> None:
        key = (ioc_type, value.lower())
        if key not in seen_iocs:
            seen_iocs.add(key)
            indicators.append(
                IndicatorOfCompromise(ioc_type=ioc_type, value=value, direction=direction)
            )

    nodes_map: dict[str, GraphNode] = {}
    edges_list: list[GraphEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_node(node: GraphNode) -> None:
        nodes_map[node.node_id] = node

    def _add_edge(edge: GraphEdge) -> None:
        key = (edge.source_id, edge.edge_type.value, edge.target_id)
        if key not in seen_edges:
            seen_edges.add(key)
            edges_list.append(edge)

    confidence = min(0.95, max(0.50, 0.50 + rule_level * 0.03))

    # Device node
    device_node = DeviceNode(
        asset_id=agent_name,
        hostname=agent_name,
        ip_addresses=(agent_ip,) if agent_ip else (),
        environment=environment,
    ).to_graph_node()
    _add_node(device_node)

    # Extract process info (Sysmon / auditd / custom data.process)
    proc_dict = _as_mapping(data.get("process"))
    proc_name = (
        str(
            proc_dict.get("name")
            or _nested_get(data, "audit", "exe")
            or _nested_get(data, "win", "eventdata", "image")
            or ""
        )
        .strip()
    )
    proc_cmdline = str(
        proc_dict.get("cmdline")
        or _nested_get(data, "audit", "command")
        or _nested_get(data, "win", "eventdata", "commandLine")
        or ""
    ).strip()
    raw_pid = (
        proc_dict.get("pid")
        or _nested_get(data, "audit", "pid")
        or _nested_get(data, "win", "eventdata", "processId")
    )
    proc_pid: int | None = None
    if raw_pid is not None:
        try:
            proc_pid = max(0, int(raw_pid))
        except (TypeError, ValueError):
            proc_pid = None

    raw_ppid = proc_dict.get("ppid") or _nested_get(data, "audit", "ppid")
    proc_ppid: int | None = None
    if raw_ppid is not None:
        try:
            proc_ppid = max(0, int(raw_ppid))
        except (TypeError, ValueError):
            proc_ppid = None

    proc_sha256 = _safe_sha256(
        proc_dict.get("sha256")
        or (syscheck.get("sha256_after") if syscheck else None)
        or data.get("sha256")
    )
    if proc_sha256:
        _add_ioc("file_hash", proc_sha256, "host")

    process_node: GraphNode | None = None
    if proc_name:
        _add_ioc("process", proc_name, "host")
        pid_val = proc_pid if proc_pid is not None else 0
        proc_key = f"{agent_name}:{pid_val}:{int(occurred_at.timestamp())}"
        process_node = ProcessNode(
            process_key=proc_key,
            device_id=agent_name,
            pid=pid_val,
            name=proc_name[:256],
            cmdline=proc_cmdline[:2048],
            sha256=proc_sha256,
            parent_pid=proc_ppid,
        ).to_graph_node()
        _add_node(process_node)
        _add_edge(
            GraphEdge(
                edge_type=EdgeType.RUNS,
                source_id=device_node.node_id,
                source_label=NodeLabel.DEVICE,
                target_id=process_node.node_id,
                target_label=NodeLabel.PROCESS,
                first_seen=occurred_at,
                last_seen=occurred_at,
                confidence=confidence,
                evidence_ref=digest,
                investigation_id=investigation_id,
            )
        )

    # Extract user principals
    raw_users: list[str] = []
    for candidate in (
        data.get("srcuser"),
        data.get("dstuser"),
        data.get("user"),
        proc_dict.get("user"),
        _nested_get(data, "audit", "euid_name"),
        _nested_get(data, "win", "eventdata", "user"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            cleaned_u = candidate.strip()
            if cleaned_u not in raw_users:
                raw_users.append(cleaned_u)

    is_privesc = event_type == "identity.privilege_escalation"
    for uname in raw_users:
        _add_ioc("user", uname, "host")
        user_node = UserNode(
            principal_id=uname,
            username=uname,
            privilege_tier=_infer_privilege_tier(uname, is_privilege_escalation=is_privesc),
        ).to_graph_node()
        _add_node(user_node)
        if process_node is not None:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.EXECUTED_BY,
                    source_id=process_node.node_id,
                    source_label=NodeLabel.PROCESS,
                    target_id=user_node.node_id,
                    target_label=NodeLabel.USER,
                    first_seen=occurred_at,
                    last_seen=occurred_at,
                    confidence=confidence,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )
        else:
            _add_edge(
                GraphEdge(
                    edge_type=EdgeType.HAS_ACCESS_TO,
                    source_id=user_node.node_id,
                    source_label=NodeLabel.USER,
                    target_id=device_node.node_id,
                    target_label=NodeLabel.DEVICE,
                    first_seen=occurred_at,
                    last_seen=occurred_at,
                    confidence=confidence,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                )
            )

    # Extract IPs (srcip = inbound remote attacker or source; dstip/remote_ip = outbound target)
    src_ip = _safe_ip(data.get("srcip") or data.get("source_ip"))
    dst_ip = _safe_ip(data.get("dstip") or data.get("remote_ip") or data.get("destination_ip"))

    if src_ip and src_ip != agent_ip:
        _add_ioc("ip", src_ip, "inbound")
        src_ip_node = IPAddressNode(
            ip=src_ip,
            is_internal=_is_internal_ip(src_ip),
        ).to_graph_node()
        _add_node(src_ip_node)
        _add_edge(
            GraphEdge(
                edge_type=EdgeType.COMMUNICATES_WITH,
                source_id=src_ip_node.node_id,
                source_label=NodeLabel.IP_ADDRESS,
                target_id=device_node.node_id,
                target_label=NodeLabel.DEVICE,
                first_seen=occurred_at,
                last_seen=occurred_at,
                confidence=confidence,
                evidence_ref=digest,
                investigation_id=investigation_id,
            )
        )

    if dst_ip and dst_ip != agent_ip:
        _add_ioc("ip", dst_ip, "outbound")
        dst_ip_node = IPAddressNode(
            ip=dst_ip,
            is_internal=_is_internal_ip(dst_ip),
        ).to_graph_node()
        _add_node(dst_ip_node)
        comm_source = process_node if process_node is not None else device_node
        _add_edge(
            GraphEdge(
                edge_type=EdgeType.COMMUNICATES_WITH,
                source_id=comm_source.node_id,
                source_label=comm_source.label,
                target_id=dst_ip_node.node_id,
                target_label=NodeLabel.IP_ADDRESS,
                first_seen=occurred_at,
                last_seen=occurred_at,
                confidence=confidence,
                evidence_ref=digest,
                investigation_id=investigation_id,
            )
        )

    # Extract domain IOCs
    domain = _safe_domain(
        data.get("domain")
        or data.get("dst_domain")
        or _nested_get(data, "dns", "question")
        or proc_dict.get("remote_domain")
    )
    if domain:
        _add_ioc("domain", domain, "outbound")
        dom_node = DomainNode(fqdn=domain, first_seen=occurred_at).to_graph_node()
        _add_node(dom_node)
        comm_source = process_node if process_node is not None else device_node
        _add_edge(
            GraphEdge(
                edge_type=EdgeType.COMMUNICATES_WITH,
                source_id=comm_source.node_id,
                source_label=comm_source.label,
                target_id=dom_node.node_id,
                target_label=NodeLabel.DOMAIN,
                first_seen=occurred_at,
                last_seen=occurred_at,
                confidence=confidence,
                evidence_ref=digest,
                investigation_id=investigation_id,
            )
        )

    # Extract CVE / Vulnerability records
    vuln_dict = _as_mapping(data.get("vulnerability"))
    cve_candidates: set[str] = set()
    if isinstance(vuln_dict.get("cve"), str):
        for match in _CVE_RE.findall(vuln_dict["cve"]):
            cve_candidates.add(match.upper())
    for match in _CVE_RE.findall(f"{title} {full_log}"):
        cve_candidates.add(match.upper())

    for cve_id in sorted(cve_candidates):
        _add_ioc("cve", cve_id, "host")
        raw_cvss = vuln_dict.get("cvss", {})
        cvss_score = 7.0
        if isinstance(raw_cvss, Mapping):
            cvss3 = raw_cvss.get("cvss3")
            if isinstance(cvss3, Mapping) and cvss3.get("base_score") is not None:
                try:
                    cvss_score = float(cvss3["base_score"])
                except (TypeError, ValueError):
                    cvss_score = 7.0
        elif isinstance(vuln_dict.get("cvss3_score"), (int, float)):
            cvss_score = float(vuln_dict["cvss3_score"])
        vuln_node = VulnerabilityNode(
            cve_id=cve_id,
            cvss_score=max(0.0, min(10.0, cvss_score)),
        ).to_graph_node()
        _add_node(vuln_node)
        _add_edge(
            GraphEdge(
                edge_type=EdgeType.AFFECTED_BY,
                source_id=device_node.node_id,
                source_label=NodeLabel.DEVICE,
                target_id=vuln_node.node_id,
                target_label=NodeLabel.VULNERABILITY,
                first_seen=occurred_at,
                last_seen=occurred_at,
                confidence=confidence,
                evidence_ref=digest,
                investigation_id=investigation_id,
            )
        )

    metadata: dict[str, Any] = {
        "wazuh_alert_id": str(raw_alert.get("id") or ""),
        "wazuh_rule_id": rule_id,
        "wazuh_rule_level": rule_level,
        "wazuh_rule_groups": list(rule.get("groups") or []),
        "wazuh_agent_id": agent_id,
        "wazuh_agent_name": agent_name,
    }
    if investigation_id is not None:
        metadata["investigation_id"] = str(investigation_id)

    event = SecurityEvent(
        source_integration="wazuh",
        event_type=event_type,
        title=title,
        severity=severity,
        raw_payload_hash=digest,
        indicators=tuple(indicators),
        assets=tuple(assets),
        mitre_techniques=mitre_techniques,
        occurred_at=occurred_at,
        summary=summary,
        metadata=metadata,
    )

    return WazuhNormalizedBundle(
        event=event,
        nodes=tuple(nodes_map.values()),
        edges=tuple(edges_list),
        rule_id=rule_id,
        rule_level=rule_level,
    )


def parse_agent_status(item: Mapping[str, Any]) -> WazuhAgentStatus:
    """Parse a Wazuh `/agents` affected_item into `WazuhAgentStatus`."""
    os_info = _as_mapping(item.get("os"))
    raw_groups = item.get("group")
    groups: tuple[str, ...] = (
        tuple(str(g) for g in raw_groups if isinstance(g, str))
        if isinstance(raw_groups, list)
        else ((str(raw_groups),) if isinstance(raw_groups, str) and raw_groups else ())
    )
    keep_alive_raw = item.get("lastKeepAlive")
    keep_alive = parse_wazuh_timestamp(keep_alive_raw) if keep_alive_raw else None
    return WazuhAgentStatus(
        agent_id=str(item.get("id") or "unknown"),
        name=str(item.get("name") or item.get("id") or "unknown"),
        ip=_safe_ip(item.get("ip")),
        status=str(item.get("status") or "unknown"),
        os_name=str(os_info.get("name") or ""),
        os_version=str(os_info.get("version") or ""),
        version=str(item.get("version") or ""),
        last_keep_alive=keep_alive,
        group=groups,
    )


def parse_vulnerability_record(item: Mapping[str, Any]) -> WazuhVulnerabilityRecord:
    """Parse a Wazuh `/vulnerability/{agent_id}` affected_item."""
    sev_raw = str(item.get("severity") or "medium").lower()
    sev_map: dict[str, EventSeverity] = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "info",
        "none": "info",
    }
    raw_score = item.get("cvss3_score", item.get("cvss2_score", 5.0))
    try:
        cvss = max(0.0, min(10.0, float(raw_score)))
    except (TypeError, ValueError):
        cvss = 5.0

    return WazuhVulnerabilityRecord(
        cve=str(item.get("cve") or "CVE-0000-0000").upper(),
        severity=sev_map.get(sev_raw, "medium"),
        cvss_score=cvss,
        package_name=str(item.get("name") or ""),
        package_version=str(item.get("version") or ""),
        title=str(item.get("title") or ""),
        status=str(item.get("status") or "VALID"),
    )


def parse_package_record(item: Mapping[str, Any]) -> WazuhPackageRecord:
    """Parse a Wazuh `/syscollector/{agent_id}/packages` affected_item."""
    return WazuhPackageRecord(
        name=str(item.get("name") or "unknown"),
        version=str(item.get("version") or ""),
        architecture=str(item.get("architecture") or ""),
        vendor=str(item.get("vendor") or ""),
        format=str(item.get("format") or ""),
    )


def parse_process_record(item: Mapping[str, Any]) -> WazuhProcessRecord:
    """Parse a Wazuh `/syscollector/{agent_id}/processes` affected_item."""
    try:
        pid = max(0, int(item.get("pid", 0)))
    except (TypeError, ValueError):
        pid = 0
    ppid: int | None = None
    if item.get("ppid") is not None:
        try:
            ppid = max(0, int(item["ppid"]))
        except (TypeError, ValueError):
            ppid = None
    start_time: int | None = None
    if item.get("start_time") is not None:
        try:
            start_time = int(item["start_time"])
        except (TypeError, ValueError):
            start_time = None
    return WazuhProcessRecord(
        pid=pid,
        ppid=ppid,
        name=str(item.get("name") or "unknown"),
        cmdline=str(item.get("cmd") or item.get("cmdline") or ""),
        user=str(item.get("euser") or item.get("ruser") or item.get("user") or ""),
        state=str(item.get("state") or ""),
        start_time=start_time,
    )


def parse_fim_event(item: Mapping[str, Any]) -> WazuhFimEvent:
    """Parse a Wazuh `/syscheck/{agent_id}` affected_item."""
    mtime_raw = item.get("mtime") or item.get("date")
    mtime = parse_wazuh_timestamp(mtime_raw) if mtime_raw else None
    size: int | None = None
    if item.get("size") is not None:
        try:
            size = max(0, int(item["size"]))
        except (TypeError, ValueError):
            size = None
    return WazuhFimEvent(
        file_path=str(item.get("file") or item.get("path") or "unknown"),
        event_type=str(item.get("event") or item.get("type") or "modified"),
        sha256=_safe_sha256(item.get("sha256")),
        md5=str(item.get("md5")) if item.get("md5") else None,
        size=size,
        uname=str(item.get("uname") or ""),
        perm=str(item.get("perm") or ""),
        mtime=mtime,
    )
