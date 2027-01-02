"""Unit tests for strictly read-only Cisco IOS-XE/ASA and Juniper Junos discovery adapters."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from core.storage.evidence_store import EvidenceStore
from integrations.firewalls import (
    CiscoReadOnlyAdapter,
    FirewallProhibitedOperationError,
    JuniperReadOnlyAdapter,
    MutatingCommandBlockedError,
    StaticCommandTransport,
    parse_cisco_acls,
    parse_cisco_routes,
    validate_cisco_readonly_command,
    validate_juniper_readonly_command,
)
from intelligence.knowledge_graph import KnowledgeGraphService
from intelligence.knowledge_graph.ontology import EdgeType, NodeLabel

# ---------------------------------------------------------------------------
# Realistic Cisco IOS-XE & ASA Fixtures
# ---------------------------------------------------------------------------

CISCO_RUNNING_CONFIG = """
!
hostname edge-fw-cisco-01
!
interface GigabitEthernet0/0
 description External WAN Uplink
 nameif outside
 ip address 198.51.100.2 255.255.255.248
!
interface Vlan100
 description Corporate Server Segment
 nameif corp-inside
 ip address 10.10.20.1 255.255.255.0
!
interface Vlan200
 description DMZ Segment
 nameif dmz
 ip address 172.16.10.1 255.255.255.0
!
interface GigabitEthernet0/3
 description Unused Port
 shutdown
!
"""

CISCO_IP_INT_BRIEF = """
Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet0/0     198.51.100.2    YES manual up                    up
Vlan100                10.10.20.1      YES manual up                    up
Vlan200                172.16.10.1     YES manual up                    up
GigabitEthernet0/3     unassigned      YES unset  administratively down down
"""

CISCO_IP_ROUTE = """
C    10.10.20.0/24 is directly connected, Vlan100
C    172.16.10.0/24 is directly connected, Vlan200
O    10.10.30.0/24 [110/20] via 10.10.20.254, Vlan100
S*   0.0.0.0/0 [1/0] via 198.51.100.1, GigabitEthernet0/0
"""

CISCO_ACCESS_LISTS = """
Extended IP access list EDGE_EGRESS
    10 deny tcp 10.10.20.0 0.0.0.255 host 198.51.100.77 eq 443
    20 permit tcp 10.10.20.0 0.0.0.255 any eq https
    30 permit udp 10.10.20.0 0.0.0.255 any eq domain
    40 permit ip any any
"""

CISCO_ASA_ACL_AND_ROUTES = """
access-list OUTSIDE_OUT line 1 extended deny tcp 10.10.20.0 255.255.255.0 host 198.51.100.77 eq 443
access-list OUTSIDE_OUT line 2 extended permit tcp 10.10.20.0 255.255.255.0 any eq 443
"""

CISCO_ASA_ROUTES = """
S    0.0.0.0 0.0.0.0 [1/0] via 198.51.100.1, outside
C    10.10.20.0 255.255.255.0 is directly connected, corp-inside
"""


# ---------------------------------------------------------------------------
# Realistic Juniper Junos Fixtures
# ---------------------------------------------------------------------------

JUNOS_INTERFACES_TERSE = """
Interface               Admin Link Proto    Local                 Remote
ge-0/0/0.0              up    up   inet     10.10.20.1/24
ge-0/0/1.0              up    up   inet     198.51.100.2/29
irb.200                 up    up   inet     172.16.20.1/24
ge-0/0/3.0              down  down inet     10.10.99.1/24
"""

JUNOS_INTERFACES_SET = """
set interfaces ge-0/0/0 unit 0 description "Corporate Trust LAN"
set interfaces ge-0/0/0 unit 0 vlan-id 100
set interfaces ge-0/0/0 unit 0 family inet address 10.10.20.1/24
set interfaces ge-0/0/1 unit 0 description "External Untrust WAN"
set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.2/29
set interfaces irb unit 200 description "DMZ Segment"
set interfaces irb unit 200 family inet address 172.16.20.1/24
"""

JUNOS_ZONES_SET = """
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set security zones security-zone dmz interfaces irb.200
"""

JUNOS_ROUTES = """
inet.0: 3 destinations, 3 routes (3 active, 0 holddown, 0 hidden)
0.0.0.0/0          *[Static/5] 12d 04:10:00
                    > to 198.51.100.1 via ge-0/0/1.0
10.10.20.0/24      *[Direct/0] 12d 04:10:00
                    > via ge-0/0/0.0
10.10.30.0/24      *[OSPF/10] 1d 02:15:00, metric 20
                    > to 10.10.20.254 via ge-0/0/0.0
"""

_P = "set security policies from-zone trust to-zone untrust policy"
JUNOS_SECURITY_POLICIES_SET = "\n".join(
    [
        f"{_P} block-c2 match source-address 10.10.20.0/24",
        f"{_P} block-c2 match destination-address 198.51.100.77/32",
        f"{_P} block-c2 match application junos-https",
        f"{_P} block-c2 then deny",
        f"{_P} allow-web match source-address 10.10.20.0/24",
        f"{_P} allow-web match destination-address any",
        f"{_P} allow-web match application junos-https",
        f"{_P} allow-web then permit",
        f"{_P} legacy-any match source-address any",
        f"{_P} legacy-any match destination-address any",
        f"{_P} legacy-any match application any",
        f"{_P} legacy-any then permit",
    ]
)

JUNOS_FIREWALL_FILTER_SET = """
set firewall family inet filter EDGE_PROTECT term drop-scanner from source-address 203.0.113.44/32
set firewall family inet filter EDGE_PROTECT term drop-scanner from protocol tcp
set firewall family inet filter EDGE_PROTECT term drop-scanner from destination-port 22
set firewall family inet filter EDGE_PROTECT term drop-scanner then discard
"""


# ---------------------------------------------------------------------------
# Cisco Read-Only Discovery Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_cisco_readonly_adapter_discovers_interfaces_routes_acls_and_kg() -> None:
    """Verify Cisco IOS-XE & ASA parsing, KG NetworkSegment/Firewall sync, and Evidence."""
    evidence = EvidenceStore()
    kg = KnowledgeGraphService()
    inv_id = uuid4()

    transport = StaticCommandTransport(
        {
            "show running-config": CISCO_RUNNING_CONFIG,
            "show ip interface brief": CISCO_IP_INT_BRIEF,
            "show ip route": CISCO_IP_ROUTE,
            "show access-lists": CISCO_ACCESS_LISTS,
        }
    )

    adapter = CiscoReadOnlyAdapter(
        device_id="cisco-edge-01",
        hostname="edge-fw-cisco-01.corp.internal",
        platform="ios-xe",
        transport=transport,
        environment="prod",
        evidence_store=evidence,
        knowledge_graph=kg,
    )

    topo = await adapter.discover_topology(investigation_id=inv_id, sync_graph=True)

    assert topo.vendor == "cisco"
    assert topo.platform == "ios-xe"
    assert len(topo.interfaces) == 4
    vlan100 = next(i for i in topo.interfaces if i.name == "Vlan100")
    assert vlan100.ip_address == "10.10.20.1"
    assert vlan100.cidr == "10.10.20.0/24"
    assert vlan100.vlan_id == 100
    assert vlan100.zone == "corp-inside"
    assert vlan100.status == "up"

    unused = next(i for i in topo.interfaces if i.name == "GigabitEthernet0/3")
    assert unused.status == "admin_down"

    # Routes parsed accurately
    assert len(topo.routes) == 4
    default_route = next(r for r in topo.routes if r.destination_cidr == "0.0.0.0/0")
    assert default_route.protocol == "static"
    assert default_route.next_hop == "198.51.100.1"
    ospf_route = next(r for r in topo.routes if r.destination_cidr == "10.10.30.0/24")
    assert ospf_route.protocol == "ospf"
    assert ospf_route.administrative_distance == 110
    assert ospf_route.metric == 20

    # ACLs parsed accurately + overly permissive `permit ip any any` flagged safely!
    assert len(topo.acl_rules) == 3
    deny_c2 = topo.acl_rules[0]
    assert deny_c2.action == "deny"
    assert deny_c2.src_cidr == "10.10.20.0/24"
    assert deny_c2.dst_cidr == "198.51.100.77/32"
    assert deny_c2.dst_port == 443
    assert deny_c2.proto == "tcp"
    assert len(topo.overly_permissive_rules) == 1
    assert "permit ip any any" in topo.overly_permissive_rules[0]

    # Cisco ASA netmask format also parses cleanly
    asa_rules, asa_perm = parse_cisco_acls(CISCO_ASA_ACL_AND_ROUTES)
    assert len(asa_rules) == 2
    assert asa_perm == ()
    assert asa_rules[0].src_cidr == "10.10.20.0/24"
    assert asa_rules[0].dst_cidr == "198.51.100.77/32"
    asa_routes = parse_cisco_routes(CISCO_ASA_ROUTES)
    assert len(asa_routes) == 2
    assert asa_routes[0].destination_cidr == "0.0.0.0/0"

    # Knowledge Graph populated with Firewall Device + NetworkSegments + PROTECTED_BY edges
    fw_node = await kg.get_node("Device:cisco-edge-01")
    assert fw_node is not None and fw_node.label == NodeLabel.DEVICE
    prot_edges = await kg.get_edges(
        target_id="Device:cisco-edge-01",
        edge_type=EdgeType.PROTECTED_BY,
    )
    assert len(prot_edges) == 3  # outside, corp-inside, dmz

    # All raw CLI outputs archived in EvidenceStore
    for digest in topo.evidence_digests:
        assert evidence.exists(digest)

    # Confirm ONLY allowlisted `show` commands were ever sent to the transport
    assert all(cmd.startswith("show ") for cmd in transport.executed_commands)


# ---------------------------------------------------------------------------
# Juniper Junos Read-Only Discovery Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_juniper_readonly_adapter_discovers_interfaces_routes_policies_and_kg() -> None:
    """Verify Juniper Junos parsing, KG NetworkSegment/Firewall sync, and Evidence archival."""
    evidence = EvidenceStore()
    kg = KnowledgeGraphService()
    inv_id = uuid4()

    transport = StaticCommandTransport(
        {
            "show interfaces terse": JUNOS_INTERFACES_TERSE,
            "show configuration interfaces | display set": JUNOS_INTERFACES_SET,
            "show configuration security zones | display set": JUNOS_ZONES_SET,
            "show route": JUNOS_ROUTES,
            "show configuration security policies | display set": JUNOS_SECURITY_POLICIES_SET,
            "show configuration firewall | display set": JUNOS_FIREWALL_FILTER_SET,
        }
    )

    adapter = JuniperReadOnlyAdapter(
        device_id="juniper-srx-01",
        hostname="srx-edge-01.corp.internal",
        transport=transport,
        environment="prod",
        evidence_store=evidence,
        knowledge_graph=kg,
    )

    topo = await adapter.discover_topology(investigation_id=inv_id, sync_graph=True)

    assert topo.vendor == "juniper"
    assert topo.platform == "junos"
    assert len(topo.interfaces) == 4
    trust_if = next(i for i in topo.interfaces if i.name == "ge-0/0/0.0")
    assert trust_if.cidr == "10.10.20.0/24"
    assert trust_if.vlan_id == 100
    assert trust_if.zone == "trust"
    assert trust_if.status == "up"

    dmz_if = next(i for i in topo.interfaces if i.name == "irb.200")
    assert dmz_if.vlan_id == 200
    assert dmz_if.zone == "dmz"

    # Routes parsed accurately
    assert len(topo.routes) == 3
    ospf = next(r for r in topo.routes if r.destination_cidr == "10.10.30.0/24")
    assert ospf.protocol == "ospf"
    assert ospf.metric == 20
    assert ospf.next_hop == "10.10.20.254"

    # Security policies & stateless firewall filters parsed + overly permissive policy flagged
    assert len(topo.acl_rules) == 3
    c2_pol = next(r for r in topo.acl_rules if "block-c2" in r.rule_id)
    assert c2_pol.action == "deny"
    assert c2_pol.src_zone == "trust"
    assert c2_pol.dst_zone == "untrust"
    assert c2_pol.dst_cidr == "198.51.100.77/32"
    assert c2_pol.dst_port == 443

    drop_scan = next(r for r in topo.acl_rules if "drop-scanner" in r.rule_id)
    assert drop_scan.action == "drop"
    assert drop_scan.src_cidr == "203.0.113.44/32"
    assert drop_scan.dst_port == 22

    assert len(topo.overly_permissive_rules) == 1
    assert "legacy-any" in topo.overly_permissive_rules[0]

    # Knowledge Graph populated cleanly
    fw_node = await kg.get_node("Device:juniper-srx-01")
    assert fw_node is not None and fw_node.label == NodeLabel.DEVICE
    prot_edges = await kg.get_edges(
        target_id="Device:juniper-srx-01",
        edge_type=EdgeType.PROTECTED_BY,
    )
    assert len(prot_edges) == 4


# ---------------------------------------------------------------------------
# Strict Read-Only Command Allowlist & Mutating CLI Rejection Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_cisco_and_juniper_adapters_reject_all_mutating_and_config_commands() -> None:
    """Assert immediate rejection of config-mode, mutating, and shell-chained CLI commands."""
    cisco_transport = StaticCommandTransport({})
    juniper_transport = StaticCommandTransport({})

    # 1. Both adapters permanently reject can_write=True
    with pytest.raises(FirewallProhibitedOperationError):
        CiscoReadOnlyAdapter(device_id="c1", transport=cisco_transport, can_write=True)
    with pytest.raises(FirewallProhibitedOperationError):
        JuniperReadOnlyAdapter(device_id="j1", transport=juniper_transport, can_write=True)

    cisco = CiscoReadOnlyAdapter(device_id="c1", transport=cisco_transport)
    juniper = JuniperReadOnlyAdapter(device_id="j1", transport=juniper_transport)

    # 2. Mutating Cisco commands blocked immediately BEFORE reaching transport
    cisco_mutating = [
        "conf t",
        "configure terminal",
        "write memory",
        "wr",
        "copy running-config startup-config",
        "reload",
        "erase startup-config",
        "no ip route 0.0.0.0 0.0.0.0 198.51.100.1",
        "clear access-list counters",
        "access-list 100 permit ip any any",
        "show version | redirect flash:leak.txt",
        "show ip route\nconf t",
        "show version; reload",
        "debug ip packet",
    ]
    for bad_cmd in cisco_mutating:
        with pytest.raises(MutatingCommandBlockedError):
            validate_cisco_readonly_command(bad_cmd)
        # Also verify runtime enforcement even if static typing is bypassed via Any
        bad_any: Any = bad_cmd
        with pytest.raises(MutatingCommandBlockedError):
            await cisco.run_show_command(bad_any)

    assert cisco_transport.executed_commands == []

    # 3. Mutating Juniper Junos commands blocked immediately BEFORE reaching transport
    juniper_mutating = [
        "configure",
        "configure private",
        "edit security policies",
        "set security policies from-zone trust to-zone untrust policy p1 then permit",
        "delete firewall family inet filter EDGE_PROTECT",
        "commit",
        "commit confirmed 5",
        "rollback 1",
        "request system reboot",
        "load override /var/tmp/evil.conf",
        "clear firewall all",
        "start shell",
        "show version | save /var/tmp/pwned",
        "show route\nconfigure",
        "show route; commit",
    ]
    for bad_cmd in juniper_mutating:
        with pytest.raises(MutatingCommandBlockedError):
            validate_juniper_readonly_command(bad_cmd)
        bad_any = bad_cmd
        with pytest.raises(MutatingCommandBlockedError):
            await juniper.run_show_command(bad_any)

    assert juniper_transport.executed_commands == []
