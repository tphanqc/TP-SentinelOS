"""Strictly read-only Juniper Junos network discovery adapter (§11.2).

Security invariants:
- Compile-time (`JuniperReadOnlyCommand` Literal type) AND runtime
  (`JUNIPER_ALLOWED_COMMANDS` exact allowlist + mutating-verb/injection denylist)
  guarantee ZERO configuration-mode (`configure`, `edit`, `set`, `delete`, `commit`,
  `rollback`, `request`, `load`, `file ...`) commands can ever be sent.
- Enforces `can_write=False` at initialization; exposes ZERO mutating methods.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal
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

JuniperReadOnlyCommand = Literal[
    "show version",
    "show interfaces terse",
    "show configuration interfaces",
    "show configuration interfaces | display set",
    "show route",
    "show security zones",
    "show configuration security zones | display set",
    "show configuration security policies",
    "show configuration security policies | display set",
    "show configuration firewall",
    "show configuration firewall | display set",
]

JUNIPER_ALLOWED_COMMANDS: frozenset[str] = frozenset(
    {
        "show version",
        "show interfaces terse",
        "show configuration interfaces",
        "show configuration interfaces | display set",
        "show route",
        "show security zones",
        "show configuration security zones | display set",
        "show configuration security policies",
        "show configuration security policies | display set",
        "show configuration firewall",
        "show configuration firewall | display set",
    }
)

_FORBIDDEN_CONTROL_RE = re.compile(r"[\r\n;&`$<>]")
_JUNIPER_MUTATING_PREFIXES: tuple[str, ...] = (
    "configure",
    "conf",
    "edit",
    "set ",
    "delete",
    "commit",
    "rollback",
    "load",
    "replace",
    "rename",
    "deactivate",
    "activate",
    "request",
    "clear",
    "file ",
    "start ",
    "restart",
    "op ",
)

_JUNOS_APP_MAP: dict[str, tuple[FirewallProtocol, int | None]] = {
    "junos-https": ("tcp", 443),
    "junos-http": ("tcp", 80),
    "junos-ssh": ("tcp", 22),
    "junos-dns-udp": ("udp", 53),
    "junos-dns-tcp": ("tcp", 53),
    "junos-smb": ("tcp", 445),
    "junos-rdp": ("tcp", 3389),
    "junos-icmp-all": ("icmp", None),
    "any": ("any", None),
}


def validate_juniper_readonly_command(command: str) -> str:
    """Enforce strict read-only allowlist for Juniper Junos operational commands."""
    if not isinstance(command, str) or not command.strip():
        msg = "Empty Juniper Junos command rejected"
        raise MutatingCommandBlockedError(msg)

    if _FORBIDDEN_CONTROL_RE.search(command):
        msg = (
            f"Blocked Juniper command containing forbidden control/chaining chars: {command!r}"
        )
        raise MutatingCommandBlockedError(msg)

    normalized = " ".join(command.strip().lower().split())
    if any(normalized.startswith(prefix) for prefix in _JUNIPER_MUTATING_PREFIXES):
        msg = f"Blocked mutating/configuration-mode Juniper Junos command: {command!r}"
        raise MutatingCommandBlockedError(msg)

    # Disallow dangerous pipe modifiers (e.g. `| save`, `| request`, `| shell`)
    if "|" in normalized and not normalized.endswith("| display set"):
        msg = f"Blocked non-allowlisted Juniper pipe modifier in command: {command!r}"
        raise MutatingCommandBlockedError(msg)

    if normalized not in JUNIPER_ALLOWED_COMMANDS:
        msg = f"Juniper command {command!r} is not in the read-only discovery allowlist"
        raise MutatingCommandBlockedError(msg)

    return normalized


def _infer_exposure(zone: str, cidr: str | None) -> ZoneExposure:
    low = zone.lower()
    if any(tok in low for tok in ("untrust", "outside", "wan", "external", "internet")):
        return "internet_facing"
    if "dmz" in low:
        return "dmz"
    if any(tok in low for tok in ("isolated", "quarantine", "mgmt")):
        return "isolated"
    if cidr == "0.0.0.0/0":
        return "internet_facing"
    return "internal"


def parse_juniper_interfaces(
    output: str,
    *,
    zones_output: str = "",
) -> tuple[NetworkInterfaceInfo, ...]:
    """Parse Junos `show interfaces terse` and `show configuration interfaces | display set`."""
    interfaces: dict[str, dict[str, object]] = {}
    iface_to_zone: dict[str, str] = {}

    # Optional zone binding map from `show configuration security zones | display set`
    for zline in zones_output.splitlines():
        zm = re.match(
            r"^set\s+security\s+zones\s+security-zone\s+(\S+)\s+interfaces\s+(\S+)",
            zline.strip(),
            re.IGNORECASE,
        )
        if zm:
            zone_name, if_name = zm.groups()
            iface_to_zone[if_name] = zone_name

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # `set interfaces ge-0/0/0 unit 0 family inet address 10.10.20.1/24`
        m_set_ip = re.match(
            r"^set\s+interfaces\s+(\S+)\s+unit\s+(\d+)\s+family\s+inet\s+address\s+(\S+)$",
            line,
            re.IGNORECASE,
        )
        if m_set_ip:
            base_if, unit, addr_cidr = m_set_ip.groups()
            full_name = f"{base_if}.{unit}"
            try:
                iface_obj = ipaddress.ip_interface(addr_cidr)
            except ValueError:
                continue
            vlan_id = int(unit) if (base_if.lower() == "irb" and 1 <= int(unit) <= 4094) else None
            entry = interfaces.setdefault(
                full_name,
                {
                    "name": full_name,
                    "ip_address": None,
                    "cidr": None,
                    "vlan_id": vlan_id,
                    "zone": iface_to_zone.get(full_name, ""),
                    "status": "up",
                    "description": "",
                },
            )
            entry["ip_address"] = str(iface_obj.ip)
            entry["cidr"] = str(iface_obj.network)
            if entry["vlan_id"] is None and vlan_id is not None:
                entry["vlan_id"] = vlan_id
            continue

        # `set interfaces ge-0/0/0 unit 0 vlan-id 100`
        m_vlan = re.match(
            r"^set\s+interfaces\s+(\S+)\s+unit\s+(\d+)\s+vlan-id\s+(\d+)$",
            line,
            re.IGNORECASE,
        )
        if m_vlan:
            base_if, unit, vid = m_vlan.groups()
            full_name = f"{base_if}.{unit}"
            vnum = int(vid)
            if 1 <= vnum <= 4094:
                entry = interfaces.setdefault(
                    full_name,
                    {
                        "name": full_name,
                        "ip_address": None,
                        "cidr": None,
                        "vlan_id": vnum,
                        "zone": iface_to_zone.get(full_name, ""),
                        "status": "up",
                        "description": "",
                    },
                )
                entry["vlan_id"] = vnum
            continue

        # `set interfaces ge-0/0/0 unit 0 description "Corp LAN"`
        m_desc = re.match(
            r'^set\s+interfaces\s+(\S+)\s+unit\s+(\d+)\s+description\s+"?([^"]+)"?$',
            line,
            re.IGNORECASE,
        )
        if m_desc:
            base_if, unit, desc = m_desc.groups()
            full_name = f"{base_if}.{unit}"
            entry = interfaces.setdefault(
                full_name,
                {
                    "name": full_name,
                    "ip_address": None,
                    "cidr": None,
                    "vlan_id": None,
                    "zone": iface_to_zone.get(full_name, ""),
                    "status": "up",
                    "description": desc.strip(),
                },
            )
            entry["description"] = desc.strip()
            continue

        # Tabular `show interfaces terse`: `ge-0/0/0.0   up    up   inet   10.10.20.1/24`
        m_terse = re.match(
            r"^([A-Za-z][A-Za-z0-9/._-]+)\s+(up|down)\s+(up|down)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)",
            line,
            re.IGNORECASE,
        )
        if m_terse:
            name, admin_st, link_st, addr_cidr = m_terse.groups()
            try:
                iface_obj = ipaddress.ip_interface(addr_cidr)
            except ValueError:
                continue
            status: Literal["up", "down", "admin_down", "unknown"] = (
                "admin_down"
                if admin_st.lower() == "down"
                else ("up" if link_st.lower() == "up" else "down")
            )
            vlan_id = None
            if name.lower().startswith("irb.") and name.split(".", 1)[1].isdigit():
                vnum = int(name.split(".", 1)[1])
                if 1 <= vnum <= 4094:
                    vlan_id = vnum
            entry = interfaces.setdefault(
                name,
                {
                    "name": name,
                    "ip_address": str(iface_obj.ip),
                    "cidr": str(iface_obj.network),
                    "vlan_id": vlan_id,
                    "zone": iface_to_zone.get(name, ""),
                    "status": status,
                    "description": "",
                },
            )
            entry["ip_address"] = str(iface_obj.ip)
            entry["cidr"] = str(iface_obj.network)
            entry["status"] = status
            if not entry["zone"] and name in iface_to_zone:
                entry["zone"] = iface_to_zone[name]

    return tuple(NetworkInterfaceInfo.model_validate(interfaces[k]) for k in sorted(interfaces))


def parse_juniper_routes(output: str) -> tuple[RouteEntry, ...]:
    """Parse Juniper Junos `show route` routing table output into `RouteEntry` objects."""
    routes: list[RouteEntry] = []
    pending_dest: str | None = None
    pending_proto: str = "unknown"
    pending_ad: int | None = None
    pending_metric: int | None = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # Header line: `0.0.0.0/0 *[Static/5] ...` or `10.10.30.0/24 *[OSPF/10] metric 20`
        hdr_m = re.match(
            r"^(\d+\.\d+\.\d+\.\d+/\d+)\s+\*?\[([A-Za-z0-9-]+)/(\d+)\](.*)$",
            line,
        )
        if hdr_m:
            dest_cidr, proto, ad_str, rest = hdr_m.groups()
            pending_dest = dest_cidr
            pending_proto = proto.lower()
            pending_ad = int(ad_str)
            met_m = re.search(r"\bmetric\s+(\d+)", rest, re.IGNORECASE)
            pending_metric = int(met_m.group(1)) if met_m else None
            continue

        # Next-hop line: `> to 198.51.100.1 via ge-0/0/1.0` or `> via ge-0/0/0.0`
        if pending_dest is not None and line.startswith(">"):
            to_m = re.search(r"\bto\s+(\d+\.\d+\.\d+\.\d+)", line)
            via_m = re.search(r"\bvia\s+([A-Za-z0-9/._-]+)", line)
            routes.append(
                RouteEntry(
                    destination_cidr=pending_dest,
                    next_hop=to_m.group(1) if to_m else None,
                    interface=via_m.group(1) if via_m else "",
                    protocol=pending_proto,
                    metric=pending_metric,
                    administrative_distance=pending_ad,
                )
            )
            pending_dest = None

    return tuple(routes)


def parse_juniper_policies(output: str) -> tuple[tuple[FirewallRule, ...], tuple[str, ...]]:
    """Parse Junos `security policies | display set` and `firewall | display set` rules."""
    # Group policy attributes by `(from_zone, to_zone, policy_name)` or `filter:term`
    sec_policies: dict[tuple[str, str, str], dict[str, Any]] = {}
    fw_terms: dict[tuple[str, str], dict[str, Any]] = {}

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # Security policy `display set`:
        # `set security policies from-zone trust to-zone untrust policy block-c2 match ...`
        pm = re.match(
            r"^set\s+security\s+policies\s+from-zone\s+(\S+)\s+to-zone\s+(\S+)\s+"
            r"policy\s+(\S+)\s+(match|then)\s+(.+)$",
            line,
            re.IGNORECASE,
        )
        if pm:
            fzone, tzone, pname, section, rest = pm.groups()
            key = (fzone, tzone, pname)
            entry = sec_policies.setdefault(
                key,
                {
                    "src_zone": fzone,
                    "dst_zone": tzone,
                    "name": pname,
                    "src_cidr": "0.0.0.0/0",
                    "dst_cidr": "0.0.0.0/0",
                    "proto": "any",
                    "dst_port": None,
                    "action": "deny",
                },
            )
            parts = rest.split()
            if section.lower() == "match" and len(parts) >= 2:
                field, val = parts[0].lower(), parts[1]
                if field == "source-address":
                    entry["src_cidr"] = "0.0.0.0/0" if val.lower() == "any" else val
                elif field == "destination-address":
                    entry["dst_cidr"] = "0.0.0.0/0" if val.lower() == "any" else val
                elif field == "application":
                    proto, port = _JUNOS_APP_MAP.get(val.lower(), ("any", None))
                    entry["proto"] = proto
                    entry["dst_port"] = port
            elif section.lower() == "then" and parts:
                act = parts[0].lower()
                if act == "permit":
                    entry["action"] = "allow"
                elif act == "reject":
                    entry["action"] = "reject"
                elif act in {"deny", "discard"}:
                    entry["action"] = "drop" if act == "discard" else "deny"
            continue

        # Stateless firewall filter `display set`:
        # `set firewall family inet filter EDGE_OUT term block-c2 from destination-address ...`
        fm = re.match(
            r"^set\s+firewall\s+family\s+inet\s+filter\s+(\S+)\s+term\s+(\S+)\s+"
            r"(from|then)\s+(.+)$",
            line,
            re.IGNORECASE,
        )
        if fm:
            fname, tname, section, rest = fm.groups()
            fkey = (fname, tname)
            fentry = fw_terms.setdefault(
                fkey,
                {
                    "filter": fname,
                    "term": tname,
                    "src_cidr": "0.0.0.0/0",
                    "dst_cidr": "0.0.0.0/0",
                    "proto": "any",
                    "dst_port": None,
                    "action": "deny",
                },
            )
            parts = rest.split()
            if section.lower() == "from" and len(parts) >= 2:
                field, val = parts[0].lower(), parts[1]
                if field == "source-address":
                    fentry["src_cidr"] = val
                elif field == "destination-address":
                    fentry["dst_cidr"] = val
                elif field == "protocol" and val.lower() in {"tcp", "udp", "icmp"}:
                    fentry["proto"] = val.lower()
                elif field == "destination-port" and val.isdigit():
                    fentry["dst_port"] = int(val)
            elif section.lower() == "then" and parts:
                act = parts[0].lower()
                if act == "accept":
                    fentry["action"] = "allow"
                elif act == "discard":
                    fentry["action"] = "drop"
                elif act == "reject":
                    fentry["action"] = "reject"

    rules: list[FirewallRule] = []
    overly_permissive: list[str] = []
    priority = 10

    for (fzone, tzone, pname), p in sec_policies.items():
        rule_id = f"junos-policy-{fzone}-{tzone}-{pname}"
        try:
            rules.append(
                FirewallRule(
                    rule_id=rule_id,
                    priority=priority,
                    action=p["action"],
                    src_cidr=p["src_cidr"],
                    dst_cidr=p["dst_cidr"],
                    dst_port=p["dst_port"],
                    proto=p["proto"],
                    src_zone=fzone,
                    dst_zone=tzone,
                    description=f"Discovered Junos security policy {fzone}->{tzone}/{pname}",
                    created_by="discovery:juniper_readonly",
                )
            )
        except FirewallProhibitedOperationError:
            overly_permissive.append(f"{fzone}->{tzone}:{pname}")
        priority += 10

    for (fname, tname), f in fw_terms.items():
        rule_id = f"junos-filter-{fname}-{tname}"
        f_action: FirewallAction = f["action"]
        f_proto: FirewallProtocol = f["proto"]
        try:
            rules.append(
                FirewallRule(
                    rule_id=rule_id,
                    priority=priority,
                    action=f_action,
                    src_cidr=f["src_cidr"],
                    dst_cidr=f["dst_cidr"],
                    dst_port=f["dst_port"],
                    proto=f_proto,
                    description=f"Discovered Junos firewall filter {fname} term {tname}",
                    created_by="discovery:juniper_readonly",
                )
            )
        except FirewallProhibitedOperationError:
            overly_permissive.append(f"{fname}:{tname}")
        priority += 10

    return tuple(rules), tuple(overly_permissive)


class JuniperReadOnlyAdapter(BaseIntegrationConnector):
    """Strictly read-only Juniper Junos discovery adapter with command allowlisting."""

    def __init__(
        self,
        *,
        device_id: str,
        hostname: str | None = None,
        transport: ReadOnlyCommandTransport,
        environment: ActionEnvironment = "lab",
        can_write: bool = False,
        evidence_store: EvidenceStore | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        telemetry: TelemetryRuntime | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if can_write:
            msg = "JuniperReadOnlyAdapter permanently forbids write capability (can_write=True)"
            raise FirewallProhibitedOperationError(msg)
        config = ConnectorConfig(
            connector_id=device_id,
            integration_type="juniper_junos_readonly",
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
        self._cmd_transport = transport
        self._environment: ActionEnvironment = environment
        self._kg = knowledge_graph

    async def run_show_command(
        self,
        command: JuniperReadOnlyCommand,
        *,
        investigation_id: UUID | None = None,
    ) -> tuple[str, str]:
        """Validate `command` against the Junos read-only allowlist, execute, and archive."""
        self.enforce_capability(mode="read", operation="run_show_command")
        safe_cmd = validate_juniper_readonly_command(command)
        output = await self._cmd_transport.execute_readonly(safe_cmd)
        digest, _rec = self.archive_evidence(
            output,
            operation="juniper_show",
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
        """Discover Junos interfaces, zones, routes, and policies into KG topology entities."""
        terse_out, d_terse = await self.run_show_command(
            "show interfaces terse", investigation_id=investigation_id
        )
        if_cfg_out, d_ifcfg = await self.run_show_command(
            "show configuration interfaces | display set", investigation_id=investigation_id
        )
        zones_out, d_zones = await self.run_show_command(
            "show configuration security zones | display set", investigation_id=investigation_id
        )
        route_out, d_route = await self.run_show_command(
            "show route", investigation_id=investigation_id
        )
        pol_out, d_pol = await self.run_show_command(
            "show configuration security policies | display set",
            investigation_id=investigation_id,
        )
        fw_out, d_fw = await self.run_show_command(
            "show configuration firewall | display set",
            investigation_id=investigation_id,
        )

        interfaces = parse_juniper_interfaces(f"{if_cfg_out}\n{terse_out}", zones_output=zones_out)
        routes = parse_juniper_routes(route_out)
        acl_rules, permissive = parse_juniper_policies(f"{pol_out}\n{fw_out}")

        mgmt_ips = tuple(
            dict.fromkeys(i.ip_address for i in interfaces if i.ip_address is not None)
        )
        fw_node = DeviceNode(
            asset_id=self._device_id,
            hostname=self._hostname,
            ip_addresses=mgmt_ips,
            os="Juniper-Junos",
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
                    evidence_ref=d_ifcfg,
                    investigation_id=investigation_id,
                    properties={"vendor": "juniper", "interface": iface.name},
                )
            )

        if sync_graph and self._kg is not None:
            for node in kg_nodes:
                await self._kg.upsert_node(node)
            for edge in kg_edges:
                await self._kg.upsert_edge(edge)

        return DiscoveredFirewallTopology(
            device_id=self._device_id,
            vendor="juniper",
            platform="junos",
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
            evidence_digests=tuple(
                dict.fromkeys([d_terse, d_ifcfg, d_zones, d_route, d_pol, d_fw])
            ),
        )
