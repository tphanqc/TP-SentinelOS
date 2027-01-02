"""Strictly read-only Cisco IOS-XE / ASA network discovery adapter (§11.2).

Security invariants:
- Compile-time (`CiscoReadOnlyCommand` Literal type) AND runtime (`CISCO_ALLOWED_COMMANDS`
  exact allowlist + metacharacter/config-mode denylist) guarantee ZERO configuration-mode
  (`conf t`, `configure terminal`, `write`, `copy`, `reload`, `erase`, `no ...`) commands
  can ever be transmitted over the transport.
- Enforces `can_write=False` at initialization; exposes ZERO mutating methods.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from core.configuration.telemetry import TelemetryRuntime
from core.schemas.actions import ActionEnvironment
from core.storage.evidence_store import EvidenceStore
from integrations.base.connector import (
    BaseIntegrationConnector,
    ConnectorCapabilities,
    ConnectorConfig,
)
from integrations.firewalls.base import (
    DiscoveredFirewallTopology,
    FirewallAction,
    FirewallProhibitedOperationError,
    FirewallProtocol,
    FirewallRule,
    MutatingCommandBlockedError,
    NetworkInterfaceInfo,
    ReadOnlyCommandTransport,
    RouteEntry,
    ZoneExposure,
)
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    EdgeType,
    GraphEdge,
    GraphNode,
    NetworkSegmentNode,
    NodeLabel,
)
from intelligence.knowledge_graph.service import KnowledgeGraphService

CiscoPlatform = Literal["ios-xe", "asa"]

CiscoReadOnlyCommand = Literal[
    "show version",
    "show running-config",
    "show ip interface brief",
    "show interface ip brief",
    "show interfaces",
    "show ip route",
    "show route",
    "show access-lists",
    "show access-list",
    "show nameif",
]

CISCO_ALLOWED_COMMANDS: frozenset[str] = frozenset(
    {
        "show version",
        "show running-config",
        "show ip interface brief",
        "show interface ip brief",
        "show interfaces",
        "show ip route",
        "show route",
        "show access-lists",
        "show access-list",
        "show nameif",
    }
)

_FORBIDDEN_SHELL_CHARS_RE = re.compile(r"[\r\n;|&`$<>]")
_CISCO_MUTATING_PREFIXES: tuple[str, ...] = (
    "conf",
    "configure",
    "write",
    "wr ",
    "copy",
    "reload",
    "erase",
    "delete",
    "format",
    "clear",
    "debug",
    "undebug",
    "no ",
    "enable",
    "tclsh",
    "kron",
    "archive",
    "access-list",
    "ip ",
    "interface ",
    "router ",
)

_WELL_KNOWN_PORTS: dict[str, int] = {
    "www": 80,
    "http": 80,
    "https": 443,
    "ssh": 22,
    "telnet": 23,
    "domain": 53,
    "dns": 53,
    "smtp": 25,
    "smb": 445,
    "rdp": 3389,
    "ntp": 123,
    "snmp": 161,
    "syslog": 514,
    "bgp": 179,
}

_ROUTE_PROTO_MAP: dict[str, str] = {
    "C": "connected",
    "L": "local",
    "S": "static",
    "S*": "static",
    "O": "ospf",
    "O IA": "ospf",
    "O E1": "ospf",
    "O E2": "ospf",
    "B": "bgp",
    "D": "eigrp",
    "R": "rip",
}


def validate_cisco_readonly_command(command: str) -> str:
    """Enforce strict read-only allowlist for Cisco IOS-XE / ASA operational commands."""
    if not isinstance(command, str) or not command.strip():
        msg = "Empty Cisco command rejected"
        raise MutatingCommandBlockedError(msg)

    if _FORBIDDEN_SHELL_CHARS_RE.search(command):
        msg = (
            f"Blocked Cisco command containing forbidden control/chaining characters: {command!r}"
        )
        raise MutatingCommandBlockedError(msg)

    normalized = " ".join(command.strip().lower().split())
    if normalized == "wr" or any(
        normalized.startswith(prefix) for prefix in _CISCO_MUTATING_PREFIXES
    ):
        msg = f"Blocked mutating/configuration-mode Cisco command: {command!r}"
        raise MutatingCommandBlockedError(msg)

    if normalized not in CISCO_ALLOWED_COMMANDS:
        msg = (
            f"Cisco command {command!r} is not in the read-only discovery allowlist"
        )
        raise MutatingCommandBlockedError(msg)

    return normalized


def _mask_to_prefix(mask_str: str) -> int:
    """Convert either a subnet mask (255.255.255.0) or wildcard mask (0.0.0.255) to prefix."""
    mask_int = int(ipaddress.IPv4Address(mask_str.strip()))
    # Check if valid contiguous netmask (high bits 1, low bits 0)
    inv = mask_int ^ 0xFFFFFFFF
    if (inv & (inv + 1)) == 0:
        return bin(mask_int).count("1")
    # Otherwise interpret as Cisco inverse wildcard mask (low bits 1)
    if (mask_int & (mask_int + 1)) == 0:
        return 32 - bin(mask_int).count("1")
    msg = f"Unrecognized IPv4 subnet/wildcard mask: {mask_str!r}"
    raise ValueError(msg)


def _addr_and_mask_to_cidr(ip_str: str, mask_str: str) -> str:
    prefix = _mask_to_prefix(mask_str)
    net = ipaddress.ip_network(f"{ip_str}/{prefix}", strict=False)
    return str(net)


def _parse_port_token(token: str) -> int | None:
    cleaned = token.strip().lower()
    if cleaned.isdigit():
        val = int(cleaned)
        return val if 1 <= val <= 65535 else None
    return _WELL_KNOWN_PORTS.get(cleaned)


def _infer_exposure(zone: str, cidr: str | None) -> ZoneExposure:
    low = zone.lower()
    if any(tok in low for tok in ("outside", "untrust", "wan", "inet", "external")):
        return "internet_facing"
    if "dmz" in low:
        return "dmz"
    if any(tok in low for tok in ("isolated", "quarantine", "mgmt")):
        return "isolated"
    if cidr == "0.0.0.0/0":
        return "internet_facing"
    return "internal"


def parse_cisco_interfaces(output: str) -> tuple[NetworkInterfaceInfo, ...]:
    """Parse Cisco IOS-XE / ASA `show running-config` / `show ip interface brief` interfaces."""
    interfaces: dict[str, dict[str, object]] = {}
    current_iface: str | None = None

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            if stripped == "!":
                current_iface = None
            continue

        # Block header: `interface GigabitEthernet0/1` or `interface Vlan100`
        iface_match = re.match(r"^interface\s+(\S+)$", stripped, re.IGNORECASE)
        if iface_match:
            current_iface = iface_match.group(1)
            vlan_id: int | None = None
            vlan_m = re.search(r"(?:vlan|(?:\.))(\d+)$", current_iface, re.IGNORECASE)
            if vlan_m:
                vnum = int(vlan_m.group(1))
                if 1 <= vnum <= 4094:
                    vlan_id = vnum
            interfaces.setdefault(
                current_iface,
                {
                    "name": current_iface,
                    "ip_address": None,
                    "cidr": None,
                    "vlan_id": vlan_id,
                    "zone": "",
                    "status": "up",
                    "description": "",
                },
            )
            continue

        # Inside an `interface` config block
        if current_iface is not None and raw_line[:1].isspace():
            entry = interfaces[current_iface]
            if stripped.lower().startswith("description "):
                entry["description"] = stripped[len("description ") :].strip()
            elif stripped.lower().startswith("nameif "):
                entry["zone"] = stripped[len("nameif ") :].strip()
            elif stripped.lower().startswith("vlan "):
                parts = stripped.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    vnum = int(parts[1])
                    if 1 <= vnum <= 4094:
                        entry["vlan_id"] = vnum
            elif stripped.lower() == "shutdown":
                entry["status"] = "admin_down"
            elif stripped.lower().startswith("ip address "):
                parts = stripped.split()
                if len(parts) >= 4:
                    try:
                        ip_val = str(ipaddress.ip_address(parts[2]))
                        cidr_val = _addr_and_mask_to_cidr(ip_val, parts[3])
                        entry["ip_address"] = ip_val
                        entry["cidr"] = cidr_val
                    except ValueError:
                        pass
                elif len(parts) == 3 and "/" in parts[2]:
                    try:
                        iface_obj = ipaddress.ip_interface(parts[2])
                        entry["ip_address"] = str(iface_obj.ip)
                        entry["cidr"] = str(iface_obj.network)
                    except ValueError:
                        pass
            continue

        # Tabular `show ip interface brief` / `show interface ip brief` line
        current_iface = None
        brief_m = re.match(
            r"^([A-Za-z][A-Za-z0-9/._-]+)\s+(\d+\.\d+\.\d+\.\d+|unassigned)\s+\S+\s+\S+\s+"
            r"(up|down|administratively\s+down)\s+(up|down)$",
            stripped,
            re.IGNORECASE,
        )
        if brief_m:
            name, ip_tok, st1, st2 = brief_m.groups()
            ip_addr: str | None = None
            cidr_str: str | None = None
            if ip_tok.lower() != "unassigned":
                try:
                    ip_addr = str(ipaddress.ip_address(ip_tok))
                    cidr_str = f"{ip_addr}/32"
                except ValueError:
                    pass
            st_low = st1.lower()
            status: Literal["up", "down", "admin_down", "unknown"] = (
                "admin_down"
                if "admin" in st_low
                else ("up" if st_low == "up" and st2.lower() == "up" else "down")
            )
            existing = interfaces.get(name)
            if existing is None:
                interfaces[name] = {
                    "name": name,
                    "ip_address": ip_addr,
                    "cidr": cidr_str,
                    "vlan_id": None,
                    "zone": "",
                    "status": status,
                    "description": "",
                }
            else:
                if existing["ip_address"] is None and ip_addr is not None:
                    existing["ip_address"] = ip_addr
                if existing["cidr"] is None and cidr_str is not None:
                    existing["cidr"] = cidr_str
                existing["status"] = status

    results: list[NetworkInterfaceInfo] = []
    for name in sorted(interfaces):
        item = interfaces[name]
        results.append(NetworkInterfaceInfo.model_validate(item))
    return tuple(results)


def parse_cisco_routes(output: str) -> tuple[RouteEntry, ...]:
    """Parse Cisco IOS-XE `show ip route` and ASA `show route` routing table entries."""
    routes: list[RouteEntry] = []

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # IOS-XE CIDR form: `S* 0.0.0.0/0 [1/0] via 198.51.100.1, GigabitEthernet0/0`
        # or `C 10.10.20.0/24 is directly connected, GigabitEthernet0/1`
        m_cidr = re.match(
            r"^(S\*|O\s+IA|O\s+E1|O\s+E2|[CSOLBDR])\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(.+)$",
            line,
        )
        if m_cidr:
            code, dest_cidr, rest = m_cidr.groups()
            proto = _ROUTE_PROTO_MAP.get(re.sub(r"\s+", " ", code), "unknown")
            ad: int | None = None
            metric: int | None = None
            adm = re.search(r"\[(\d+)/(\d+)\]", rest)
            if adm:
                ad, metric = int(adm.group(1)), int(adm.group(2))
            via_m = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", rest)
            next_hop = via_m.group(1) if via_m else None
            iface_m = re.search(r",\s*([A-Za-z][A-Za-z0-9/._-]+)$", rest)
            iface = iface_m.group(1) if iface_m else ""
            routes.append(
                RouteEntry(
                    destination_cidr=dest_cidr,
                    next_hop=next_hop,
                    interface=iface,
                    protocol=proto,
                    metric=metric,
                    administrative_distance=ad,
                )
            )
            continue

        # Cisco ASA mask form: `S 0.0.0.0 0.0.0.0 [1/0] via 198.51.100.1, outside`
        m_asa = re.match(
            r"^(S\*|[CSOLBDR])\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(.+)$",
            line,
        )
        if m_asa:
            code, net_ip, mask, rest = m_asa.groups()
            try:
                dest_cidr = _addr_and_mask_to_cidr(net_ip, mask)
            except ValueError:
                continue
            proto = _ROUTE_PROTO_MAP.get(code, "unknown")
            ad = None
            metric = None
            adm = re.search(r"\[(\d+)/(\d+)\]", rest)
            if adm:
                ad, metric = int(adm.group(1)), int(adm.group(2))
            via_m = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", rest)
            next_hop = via_m.group(1) if via_m else None
            iface_m = re.search(r",\s*([A-Za-z][A-Za-z0-9/._-]+)$", rest)
            iface = iface_m.group(1) if iface_m else ""
            routes.append(
                RouteEntry(
                    destination_cidr=dest_cidr,
                    next_hop=next_hop,
                    interface=iface,
                    protocol=proto,
                    metric=metric,
                    administrative_distance=ad,
                )
            )

    return tuple(routes)


def _consume_cisco_endpoint(tokens: list[str], idx: int) -> tuple[str, int] | None:
    if idx >= len(tokens):
        return None
    tok = tokens[idx].lower()
    if tok in {"any", "any4"}:
        return "0.0.0.0/0", idx + 1
    if tok == "host" and idx + 1 < len(tokens):
        try:
            ip = str(ipaddress.ip_address(tokens[idx + 1]))
            return f"{ip}/32", idx + 2
        except ValueError:
            return None
    if idx + 1 < len(tokens):
        try:
            ip = str(ipaddress.ip_address(tokens[idx]))
            cidr = _addr_and_mask_to_cidr(ip, tokens[idx + 1])
            return cidr, idx + 2
        except ValueError:
            return None
    return None


def parse_cisco_acls(output: str) -> tuple[tuple[FirewallRule, ...], tuple[str, ...]]:
    """Parse Cisco IOS-XE & ASA extended ACL entries into ordered `FirewallRule`s.

    Returns `(rules, overly_permissive_rules)` where any discovered `permit ip any any`
    entry is flagged in `overly_permissive_rules` rather than emitting an illegal rule.
    """
    rules: list[FirewallRule] = []
    overly_permissive: list[str] = []
    current_acl = "default"
    seq_counter = 10

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("!"):
            continue

        # IOS-XE header: `Extended IP access list EDGE_OUT` or `ip access-list extended EDGE_OUT`
        hdr_m = re.match(
            r"^(?:Extended IP access list|ip access-list extended)\s+(\S+)",
            line,
            re.IGNORECASE,
        )
        if hdr_m:
            current_acl = hdr_m.group(1)
            seq_counter = 10
            continue

        tokens = line.split()
        acl_name = current_acl
        priority = seq_counter
        pos = 0

        # ASA line: `access-list OUTSIDE_OUT line 1 extended deny tcp ...`
        if tokens[0].lower() == "access-list" and len(tokens) >= 6:
            acl_name = tokens[1]
            pos = 2
            if (
                pos + 1 < len(tokens)
                and tokens[pos].lower() == "line"
                and tokens[pos + 1].isdigit()
            ):
                priority = int(tokens[pos + 1]) * 10
                pos += 2
            if pos < len(tokens) and tokens[pos].lower() == "extended":
                pos += 1
        elif tokens[0].isdigit():
            priority = int(tokens[0])
            pos = 1

        if pos + 2 >= len(tokens):
            continue

        act_tok = tokens[pos].lower()
        if act_tok not in {"permit", "deny"}:
            continue
        action: FirewallAction = "allow" if act_tok == "permit" else "deny"
        proto_tok = tokens[pos + 1].lower()
        proto_map: dict[str, FirewallProtocol] = {
            "ip": "any",
            "tcp": "tcp",
            "udp": "udp",
            "icmp": "icmp",
        }
        if proto_tok not in proto_map:
            continue
        proto: FirewallProtocol = proto_map[proto_tok]
        idx = pos + 2

        src_parsed = _consume_cisco_endpoint(tokens, idx)
        if src_parsed is None:
            continue
        src_cidr, idx = src_parsed

        dst_parsed = _consume_cisco_endpoint(tokens, idx)
        if dst_parsed is None:
            continue
        dst_cidr, idx = dst_parsed

        dst_port: int | None = None
        dst_port_range: tuple[int, int] | None = None
        if idx + 1 < len(tokens) and tokens[idx].lower() == "eq":
            dst_port = _parse_port_token(tokens[idx + 1])
        elif idx + 2 < len(tokens) and tokens[idx].lower() == "range":
            p1 = _parse_port_token(tokens[idx + 1])
            p2 = _parse_port_token(tokens[idx + 2])
            if p1 is not None and p2 is not None and p1 <= p2:
                dst_port_range = (p1, p2)

        rule_id = f"cisco-{acl_name}-{priority}"
        seq_counter = max(seq_counter + 10, priority + 10)
        try:
            rules.append(
                FirewallRule(
                    rule_id=rule_id,
                    priority=min(65535, max(1, priority)),
                    action=action,
                    src_cidr=src_cidr,
                    dst_cidr=dst_cidr,
                    dst_port=dst_port,
                    dst_port_range=dst_port_range,
                    proto=proto,
                    description=f"Discovered Cisco ACL {acl_name}: {line}"[:512],
                    created_by="discovery:cisco_readonly",
                )
            )
        except FirewallProhibitedOperationError:
            overly_permissive.append(f"{acl_name}:{line}")

    return tuple(rules), tuple(overly_permissive)


class CiscoReadOnlyAdapter(BaseIntegrationConnector):
    """Strictly read-only Cisco IOS-XE / ASA discovery adapter with command allowlisting."""

    def __init__(
        self,
        *,
        device_id: str,
        hostname: str | None = None,
        platform: CiscoPlatform = "ios-xe",
        transport: ReadOnlyCommandTransport,
        environment: ActionEnvironment = "lab",
        can_write: bool = False,
        evidence_store: EvidenceStore | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        telemetry: TelemetryRuntime | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if can_write:
            msg = "CiscoReadOnlyAdapter permanently forbids write capability (can_write=True)"
            raise FirewallProhibitedOperationError(msg)
        config = ConnectorConfig(
            connector_id=device_id,
            integration_type=f"cisco_{platform.replace('-', '_')}_readonly",
            base_url=f"https://{hostname or device_id}.local",
            capabilities=ConnectorCapabilities(can_read=True, can_write=False),
        )
        super().__init__(
            config,
            evidence_store=evidence_store,
            telemetry=telemetry,
            clock=clock,
        )
        self._device_id = device_id
        self._hostname = hostname or device_id
        self._platform: CiscoPlatform = platform
        self._cmd_transport = transport
        self._environment: ActionEnvironment = environment
        self._kg = knowledge_graph

    async def run_show_command(
        self,
        command: CiscoReadOnlyCommand,
        *,
        investigation_id: UUID | None = None,
    ) -> tuple[str, str]:
        """Validate `command` against the read-only allowlist, execute, and archive evidence."""
        self.enforce_capability(mode="read", operation="run_show_command")
        safe_cmd = validate_cisco_readonly_command(command)
        output = await self._cmd_transport.execute_readonly(safe_cmd)
        digest, _rec = self.archive_evidence(
            output,
            operation="cisco_show",
            investigation_id=investigation_id,
            content_type="text/plain",
            metadata={"device_id": self._device_id, "command": safe_cmd},
        )
        return output, digest

    async def discover_topology(
        self,
        *,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
    ) -> DiscoveredFirewallTopology:
        """Discover Cisco interfaces, routes, and ACLs into normalized KG topology entities."""
        iface_cmd: CiscoReadOnlyCommand = "show running-config"
        brief_cmd: CiscoReadOnlyCommand = (
            "show interface ip brief" if self._platform == "asa" else "show ip interface brief"
        )
        route_cmd: CiscoReadOnlyCommand = (
            "show route" if self._platform == "asa" else "show ip route"
        )
        acl_cmd: CiscoReadOnlyCommand = (
            "show access-list" if self._platform == "asa" else "show access-lists"
        )

        cfg_out, d_cfg = await self.run_show_command(iface_cmd, investigation_id=investigation_id)
        brief_out, d_brief = await self.run_show_command(
            brief_cmd, investigation_id=investigation_id
        )
        route_out, d_route = await self.run_show_command(
            route_cmd, investigation_id=investigation_id
        )
        acl_out, d_acl = await self.run_show_command(acl_cmd, investigation_id=investigation_id)

        interfaces = parse_cisco_interfaces(f"{cfg_out}\n{brief_out}")
        routes = parse_cisco_routes(route_out)
        acl_rules, permissive = parse_cisco_acls(f"{cfg_out}\n{acl_out}")

        mgmt_ips = tuple(
            dict.fromkeys(i.ip_address for i in interfaces if i.ip_address is not None)
        )
        fw_node = DeviceNode(
            asset_id=self._device_id,
            hostname=self._hostname,
            ip_addresses=mgmt_ips,
            os=f"Cisco-{self._platform.upper()}",
            environment=self._environment,
            criticality=95,
        )
        fw_graph_node = fw_node.to_graph_node()

        segments: list[NetworkSegmentNode] = []
        kg_nodes: list[GraphNode] = [fw_graph_node]
        kg_edges: list[GraphEdge] = []
        seen_segments: set[str] = set()
        now = datetime.now(UTC)

        for iface in interfaces:
            if not iface.cidr:
                continue
            seg_key = f"{self._device_id}:{iface.zone or iface.name}".lower()
            if seg_key in seen_segments:
                continue
            seen_segments.add(seg_key)
            seg = NetworkSegmentNode(
                segment_key=seg_key,
                cidr=iface.cidr,
                vlan_id=iface.vlan_id,
                zone=iface.zone or iface.name,
                environment=self._environment,
                exposure_level=_infer_exposure(iface.zone or iface.name, iface.cidr),
            )
            segments.append(seg)
            seg_gn = seg.to_graph_node()
            kg_nodes.append(seg_gn)
            kg_edges.append(
                GraphEdge(
                    edge_type=EdgeType.PROTECTED_BY,
                    source_id=seg_gn.node_id,
                    source_label=NodeLabel.NETWORK_SEGMENT,
                    target_id=fw_graph_node.node_id,
                    target_label=NodeLabel.DEVICE,
                    first_seen=now,
                    last_seen=now,
                    confidence=0.95,
                    evidence_ref=d_cfg,
                    investigation_id=investigation_id,
                    properties={"vendor": "cisco", "interface": iface.name},
                )
            )

        if sync_graph and self._kg is not None:
            for node in kg_nodes:
                await self._kg.upsert_node(node)
            for edge in kg_edges:
                await self._kg.upsert_edge(edge)

        return DiscoveredFirewallTopology(
            device_id=self._device_id,
            vendor="cisco",
            platform=self._platform,
            hostname=self._hostname,
            environment=self._environment,
            interfaces=interfaces,
            routes=routes,
            acl_rules=acl_rules,
            overly_permissive_rules=permissive,
            firewall_node=fw_node,
            segments=tuple(segments),
            kg_nodes=tuple(kg_nodes),
            kg_edges=tuple(kg_edges),
            evidence_digests=tuple(dict.fromkeys([d_cfg, d_brief, d_route, d_acl])),
        )
