"""Unit tests for multi-hop attack path traversal, blast radius, controls, and §7.2 graph."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from core.storage import AssetInventory, AssetRecord
from intelligence.knowledge_graph import (
    DeviceNode,
    EdgeType,
    GraphEdge,
    InfrastructureDependencyNode,
    IPAddressNode,
    KnowledgeGraphService,
    NetworkSegmentNode,
    NodeLabel,
    ProcessNode,
    SecurityIncidentNode,
    ThreatCampaignNode,
    UserNode,
)

EV_REF = "sha256:" + "c" * 64


async def _seed_section_7_2_reference_graph() -> tuple[KnowledgeGraphService, dict[str, str]]:
    """Build the exact §7.2 reference Security Knowledge Graph scenario:

    A[Suspicious IP] --COMMUNICATES_WITH--> B[Internal Server]
    B[Internal Server] --RUNS--> C[Process] --EXECUTED_BY--> D[User]
    D[User] --HAS_ACCESS_TO--> G[Sensitive System]
    B[Internal Server] --CONNECTED_TO--> E[Network Segment] --PROTECTED_BY--> H[Firewall]
    A[Suspicious IP] --ASSOCIATED_WITH--> F[Threat Campaign]
    """
    t0 = datetime(2026, 12, 30, 8, 0, tzinfo=UTC)
    service = KnowledgeGraphService()

    suspicious_ip = IPAddressNode(ip="198.51.100.77", is_internal=False, reputation_score=96.0)
    internal_server = DeviceNode(
        asset_id="internal-srv-01",
        hostname="internal-srv-01.corp",
        ip_addresses=("10.20.4.15",),
        os="Ubuntu 24.04",
        environment="prod",
        criticality=80,
    )
    process = ProcessNode(
        process_key="internal-srv-01:31337:1767081600",
        device_id="internal-srv-01",
        pid=31337,
        name="updater_beacon",
        cmdline="/opt/.cache/updater_beacon --c2 198.51.100.77",
    )
    user = UserNode(
        principal_id="svc_backup",
        username="svc_backup",
        department="infrastructure",
        privilege_tier="elevated",
        mfa_enabled=False,
    )
    segment = NetworkSegmentNode(
        segment_key="10.20.4.0/24",
        cidr="10.20.4.0/24",
        zone="app-tier",
        environment="prod",
        exposure_level="internal",
    )
    campaign = ThreatCampaignNode(
        campaign_id="camp-iron-beacon",
        name="Iron Beacon C2",
        actor="APT-Sim",
        mitre_techniques=("T1071.001", "T1053.005"),
        confidence=0.92,
    )
    sensitive_system = InfrastructureDependencyNode(
        service_id="sensitive-billing-db",
        name="Sensitive Billing Database",
        tier="tier0",
        sla_critical=True,
        criticality=98,
    )
    firewall = InfrastructureDependencyNode(
        service_id="fw-edge-01",
        name="Edge Firewall 01",
        tier="tier0",
        sla_critical=True,
        criticality=95,
    )
    downstream_portal = InfrastructureDependencyNode(
        service_id="customer-portal-api",
        name="Customer Portal API",
        tier="tier1",
        sla_critical=True,
        criticality=88,
    )
    prior_incident = SecurityIncidentNode(
        investigation_id=str(uuid4()),
        title="Prior Iron Beacon Sighting",
        severity="high",
        status="closed",
        created_at=t0 - timedelta(days=7),
    )

    for node in (
        suspicious_ip,
        internal_server,
        process,
        user,
        segment,
        campaign,
        sensitive_system,
        firewall,
        downstream_portal,
        prior_incident,
    ):
        await service.upsert_node(node)

    # Wire exact §7.2 edges + incoming dependency + historical incident link
    for edge in (
        GraphEdge(
            edge_type=EdgeType.COMMUNICATES_WITH,
            source_id=suspicious_ip.node_id,
            source_label=NodeLabel.IP_ADDRESS,
            target_id=internal_server.node_id,
            target_label=NodeLabel.DEVICE,
            first_seen=t0,
            last_seen=t0 + timedelta(minutes=10),
            confidence=0.95,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.RUNS,
            source_id=internal_server.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=process.node_id,
            target_label=NodeLabel.PROCESS,
            first_seen=t0,
            last_seen=t0 + timedelta(minutes=10),
            confidence=0.98,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.EXECUTED_BY,
            source_id=process.node_id,
            source_label=NodeLabel.PROCESS,
            target_id=user.node_id,
            target_label=NodeLabel.USER,
            first_seen=t0,
            last_seen=t0 + timedelta(minutes=10),
            confidence=0.92,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.HAS_ACCESS_TO,
            source_id=user.node_id,
            source_label=NodeLabel.USER,
            target_id=sensitive_system.node_id,
            target_label=NodeLabel.INFRASTRUCTURE_DEPENDENCY,
            first_seen=t0 - timedelta(days=30),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.CONNECTED_TO,
            source_id=internal_server.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=segment.node_id,
            target_label=NodeLabel.NETWORK_SEGMENT,
            first_seen=t0 - timedelta(days=30),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.PROTECTED_BY,
            source_id=segment.node_id,
            source_label=NodeLabel.NETWORK_SEGMENT,
            target_id=firewall.node_id,
            target_label=NodeLabel.INFRASTRUCTURE_DEPENDENCY,
            first_seen=t0 - timedelta(days=30),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.ASSOCIATED_WITH,
            source_id=suspicious_ip.node_id,
            source_label=NodeLabel.IP_ADDRESS,
            target_id=campaign.node_id,
            target_label=NodeLabel.THREAT_CAMPAIGN,
            first_seen=t0 - timedelta(days=5),
            last_seen=t0,
            confidence=0.90,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.DEPENDS_ON,
            source_id=downstream_portal.node_id,
            source_label=NodeLabel.INFRASTRUCTURE_DEPENDENCY,
            target_id=internal_server.node_id,
            target_label=NodeLabel.DEVICE,
            first_seen=t0 - timedelta(days=60),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF,
        ),
        GraphEdge(
            edge_type=EdgeType.ASSOCIATED_WITH,
            source_id=suspicious_ip.node_id,
            source_label=NodeLabel.IP_ADDRESS,
            target_id=prior_incident.node_id,
            target_label=NodeLabel.SECURITY_INCIDENT,
            first_seen=t0 - timedelta(days=7),
            last_seen=t0 - timedelta(days=7),
            confidence=0.88,
            evidence_ref=EV_REF,
        ),
    ):
        await service.upsert_edge(edge)

    ids = {
        "ip": suspicious_ip.node_id,
        "server": internal_server.node_id,
        "process": process.node_id,
        "user": user.node_id,
        "segment": segment.node_id,
        "campaign": campaign.node_id,
        "sensitive": sensitive_system.node_id,
        "firewall": firewall.node_id,
        "portal": downstream_portal.node_id,
        "incident": prior_incident.node_id,
    }
    return service, ids


@pytest.mark.unit
@pytest.mark.asyncio
async def test_section_7_2_reference_graph_full_exposure_path_discovery() -> None:
    """Reproduce exact §7.2 graph and assert full paths from Suspicious IP to Sensitive & FW."""
    service, ids = await _seed_section_7_2_reference_graph()

    # Query using bare IP indicator ("198.51.100.77") — resolves automatically!
    paths = await service.find_exposure_paths("198.51.100.77", max_hops=5)
    assert len(paths) >= 4

    # 1. Exact 4-hop attack path: Suspicious IP -> Internal Server -> Process -> User -> Sensitive
    expected_sensitive_chain = (
        ids["ip"],
        ids["server"],
        ids["process"],
        ids["user"],
        ids["sensitive"],
    )
    sensitive_paths = [p for p in paths if p.end_node_id == ids["sensitive"]]
    assert len(sensitive_paths) == 1
    assert sensitive_paths[0].node_ids == expected_sensitive_chain
    assert sensitive_paths[0].hop_count == 4
    assert sensitive_paths[0].reaches_sensitive_asset is True
    assert sensitive_paths[0].target_criticality == 98
    assert [s.edge_type for s in sensitive_paths[0].steps] == [
        EdgeType.COMMUNICATES_WITH,
        EdgeType.RUNS,
        EdgeType.EXECUTED_BY,
        EdgeType.HAS_ACCESS_TO,
    ]
    # Highest-criticality sensitive path is ranked #1
    assert paths[0].end_node_id == ids["sensitive"]

    # 2. Exact 3-hop path to Firewall: Suspicious IP -> Internal Server -> Network Segment -> FW
    expected_fw_chain = (ids["ip"], ids["server"], ids["segment"], ids["firewall"])
    fw_paths = [p for p in paths if p.end_node_id == ids["firewall"]]
    assert len(fw_paths) == 1
    assert fw_paths[0].node_ids == expected_fw_chain
    assert fw_paths[0].hop_count == 3
    assert [s.edge_type for s in fw_paths[0].steps] == [
        EdgeType.COMMUNICATES_WITH,
        EdgeType.CONNECTED_TO,
        EdgeType.PROTECTED_BY,
    ]

    # 3. Direct 1-hop Threat Campaign attribution
    campaign_paths = [p for p in paths if p.end_node_id == ids["campaign"]]
    assert len(campaign_paths) == 1
    assert campaign_paths[0].hop_count == 1

    # 4. Hop bound enforcement rejects max_hops > 5
    with pytest.raises(ValueError, match=r"max_hops must be in 1\.\.5"):
        await service.find_exposure_paths("198.51.100.77", max_hops=6)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_blast_radius_protecting_controls_related_incidents_and_inventory_sync() -> None:
    """Verify blast-radius estimation, upstream firewall discovery, incident linking, and sync."""
    service, ids = await _seed_section_7_2_reference_graph()

    # 1. Blast radius of isolating internal-srv-01 includes BOTH downstream portal (via incoming
    #    DEPENDS_ON) AND sensitive billing DB (via Process -> User -> HAS_ACCESS_TO)
    blast = await service.compute_asset_blast_radius("host:internal-srv-01", max_hops=4)
    assert blast.root_node_id == ids["server"]
    assert ids["sensitive"] in blast.impacted_dependencies
    assert ids["portal"] in blast.impacted_dependencies
    assert ids["user"] in blast.impacted_users
    assert blast.dependent_asset_count >= 2
    assert blast.max_criticality == 98
    assert blast.sla_critical_impacted is True

    # Blast radius from compromised User directly highlights Sensitive Billing DB
    user_blast = await service.compute_asset_blast_radius("svc_backup", max_hops=2)
    assert user_blast.impacted_dependencies == (ids["sensitive"],)
    assert user_blast.max_criticality == 98

    # 2. Protecting controls discovery from Internal Server AND from running Process
    srv_controls = await service.find_protecting_controls("internal-srv-01", max_hops=3)
    assert len(srv_controls) == 1
    assert srv_controls[0].control_node.node_id == ids["firewall"]
    assert srv_controls[0].hops_from_asset == 2
    assert srv_controls[0].via_segment_id == ids["segment"]

    proc_controls = await service.find_protecting_controls(ids["process"], max_hops=3)
    assert len(proc_controls) == 1
    assert proc_controls[0].control_node.node_id == ids["firewall"]
    assert proc_controls[0].hops_from_asset == 3

    # 3. Related incidents discovery links internal-srv-01 -> Suspicious IP -> Prior Incident
    incidents = await service.find_related_incidents("internal-srv-01", max_hops=3)
    assert len(incidents) == 1
    assert incidents[0].incident_node.node_id == ids["incident"]
    assert incidents[0].hops_from_entity == 2
    assert ids["ip"] in incidents[0].shared_indicators

    # 4. Combined RiskEngine graph enrichment helper
    enrichment = await service.enrich_risk_context("internal-srv-01", max_hops=3)
    assert enrichment.dependent_asset_count >= 2
    assert enrichment.max_downstream_criticality == 98
    assert enrichment.protecting_control_ids == (ids["firewall"],)
    assert enrichment.related_incident_ids == (ids["incident"],)

    # 5. AssetInventory sync automatically links devices to containing CIDR subnets
    inv = AssetInventory()
    inv.upsert(
        AssetRecord(
            asset_id="dmz-subnet",
            kind="subnet",
            name="DMZ Subnet",
            environment="lab",
            criticality_score=60,
            owner="netsec",
            cidr="10.99.0.0/24",
        )
    )
    inv.upsert(
        AssetRecord(
            asset_id="dmz-web-01",
            kind="host",
            name="DMZ Web 01",
            environment="lab",
            criticality_score=55,
            owner="webops",
            ip_addresses=("10.99.0.25",),
        )
    )
    sync_service = KnowledgeGraphService()
    created = await sync_service.sync_from_asset_inventory(inv)
    assert created == 3  # subnet + device + IP
    edges = await sync_service.get_edges(
        source_id="Device:dmz-web-01",
        edge_type=EdgeType.CONNECTED_TO,
    )
    assert len(edges) == 1
    assert edges[0].target_id == "NetworkSegment:10.99.0.0/24"
