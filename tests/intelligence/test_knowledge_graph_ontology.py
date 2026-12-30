"""Unit tests for the 10-entity Security Knowledge Graph ontology and AGE / Memory drivers."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from intelligence.knowledge_graph import (
    ApacheAGEGraphDriver,
    DeviceNode,
    DomainNode,
    EdgeType,
    GraphEdge,
    GraphEndpointNotFoundError,
    InfrastructureDependencyNode,
    InMemoryGraphDriver,
    IPAddressNode,
    NetworkSegmentNode,
    NodeLabel,
    ProcessNode,
    SecurityIncidentNode,
    ThreatCampaignNode,
    UserNode,
    VulnerabilityNode,
    cypher_literal,
    decode_age_edge,
    decode_age_vertex,
)

EV_REF_1 = "sha256:" + "a" * 64
EV_REF_2 = "sha256:" + "b" * 64


@pytest.mark.unit
@pytest.mark.asyncio
async def test_all_10_entities_9_edge_types_idempotent_upsert_and_time_window_queries() -> None:
    """Verify all 10 §7.2 entities, 9 edge types, idempotent merging, and temporal subgraphs."""
    t0 = datetime(2026, 12, 30, 0, 0, tzinfo=UTC)
    inv_id = uuid4()
    driver = InMemoryGraphDriver()

    # Instantiate and upsert all 10 canonical §7.2 entities
    ip_c2 = IPAddressNode(ip="198.51.100.77", is_internal=False, reputation_score=95.0)
    dom_c2 = DomainNode(fqdn="C2.Evil.Example.", reputation_score=92.0)
    user_svc = UserNode(
        principal_id="user:svc_backup",
        username="svc_backup",
        privilege_tier="elevated",
        mfa_enabled=False,
    )
    dev_web = DeviceNode(
        asset_id="prod-web-01",
        hostname="prod-web-01.corp",
        ip_addresses=("10.20.4.15",),
        environment="prod",
        criticality=85,
    )
    proc_beacon = ProcessNode(
        process_key="prod-web-01:4412:1767052800",
        device_id="prod-web-01",
        pid=4412,
        name="beacon.bin",
        sha256=EV_REF_1,
    )
    seg_dmz = NetworkSegmentNode(
        segment_key="10.20.4.0/24",
        cidr="10.20.4.0/24",
        zone="dmz",
        environment="prod",
        exposure_level="dmz",
    )
    vuln_cve = VulnerabilityNode(
        cve_id="cve-2025-1234",
        cvss_score=9.8,
        kev_listed=True,
        exploit_available=True,
    )
    campaign = ThreatCampaignNode(
        campaign_id="camp-cobalt-01",
        name="Operation Silent Beacon",
        actor="UNC-999",
        mitre_techniques=("T1071.001", "T1053.005"),
        confidence=0.88,
    )
    incident = SecurityIncidentNode(
        investigation_id=str(inv_id),
        title="Outbound C2 Beacon from prod-web-01",
        severity="high",
        created_at=t0,
    )
    dep_db = InfrastructureDependencyNode(
        service_id="svc:customer-db",
        name="Customer Billing Database",
        tier="tier0",
        sla_critical=True,
        criticality=98,
    )
    dep_fw = InfrastructureDependencyNode(
        service_id="ctrl:fw-prod-01",
        name="Prod Edge Firewall",
        tier="tier0",
        sla_critical=True,
        criticality=95,
    )

    all_nodes = (
        ip_c2,
        dom_c2,
        user_svc,
        dev_web,
        proc_beacon,
        seg_dmz,
        vuln_cve,
        campaign,
        incident,
        dep_db,
        dep_fw,
    )
    for entity in all_nodes:
        await driver.upsert_node(entity)

    assert await driver.node_count() == 11
    assert len(NodeLabel) == 10
    assert dom_c2.natural_key == "c2.evil.example"
    assert vuln_cve.natural_key == "CVE-2025-1234"

    # Upsert all 9 canonical §7.2 directed edge types
    edges = (
        GraphEdge(
            edge_type=EdgeType.COMMUNICATES_WITH,
            source_id=dev_web.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=ip_c2.node_id,
            target_label=NodeLabel.IP_ADDRESS,
            first_seen=t0,
            last_seen=t0 + timedelta(minutes=5),
            confidence=0.80,
            evidence_ref=EV_REF_1,
            investigation_id=inv_id,
        ),
        GraphEdge(
            edge_type=EdgeType.RUNS,
            source_id=dev_web.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=proc_beacon.node_id,
            target_label=NodeLabel.PROCESS,
            first_seen=t0,
            last_seen=t0 + timedelta(minutes=5),
            confidence=0.95,
            evidence_ref=EV_REF_1,
        ),
        GraphEdge(
            edge_type=EdgeType.EXECUTED_BY,
            source_id=proc_beacon.node_id,
            source_label=NodeLabel.PROCESS,
            target_id=user_svc.node_id,
            target_label=NodeLabel.USER,
            first_seen=t0,
            last_seen=t0 + timedelta(minutes=5),
            confidence=0.90,
            evidence_ref=EV_REF_1,
        ),
        GraphEdge(
            edge_type=EdgeType.CONNECTED_TO,
            source_id=dev_web.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=seg_dmz.node_id,
            target_label=NodeLabel.NETWORK_SEGMENT,
            first_seen=t0 - timedelta(days=10),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF_1,
        ),
        GraphEdge(
            edge_type=EdgeType.ASSOCIATED_WITH,
            source_id=ip_c2.node_id,
            source_label=NodeLabel.IP_ADDRESS,
            target_id=campaign.node_id,
            target_label=NodeLabel.THREAT_CAMPAIGN,
            first_seen=t0 - timedelta(days=2),
            last_seen=t0,
            confidence=0.85,
            evidence_ref=EV_REF_1,
        ),
        GraphEdge(
            edge_type=EdgeType.HAS_ACCESS_TO,
            source_id=user_svc.node_id,
            source_label=NodeLabel.USER,
            target_id=dep_db.node_id,
            target_label=NodeLabel.INFRASTRUCTURE_DEPENDENCY,
            first_seen=t0 - timedelta(days=30),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF_1,
        ),
        GraphEdge(
            edge_type=EdgeType.PROTECTED_BY,
            source_id=seg_dmz.node_id,
            source_label=NodeLabel.NETWORK_SEGMENT,
            target_id=dep_fw.node_id,
            target_label=NodeLabel.INFRASTRUCTURE_DEPENDENCY,
            first_seen=t0 - timedelta(days=30),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF_1,
        ),
        GraphEdge(
            edge_type=EdgeType.AFFECTED_BY,
            source_id=dev_web.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=vuln_cve.node_id,
            target_label=NodeLabel.VULNERABILITY,
            first_seen=t0 - timedelta(days=1),
            last_seen=t0,
            confidence=0.98,
            evidence_ref=EV_REF_1,
        ),
        GraphEdge(
            edge_type=EdgeType.DEPENDS_ON,
            source_id=dev_web.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=dep_db.node_id,
            target_label=NodeLabel.INFRASTRUCTURE_DEPENDENCY,
            first_seen=t0 - timedelta(days=30),
            last_seen=t0,
            confidence=1.0,
            evidence_ref=EV_REF_1,
        ),
    )
    for edge in edges:
        await driver.upsert_edge(edge)
    assert await driver.edge_count() == 9

    # Idempotent edge merge expands [first_seen, last_seen], keeps max confidence, merges refs
    merged_edge = await driver.upsert_edge(
        GraphEdge(
            edge_type=EdgeType.COMMUNICATES_WITH,
            source_id=dev_web.node_id,
            source_label=NodeLabel.DEVICE,
            target_id=ip_c2.node_id,
            target_label=NodeLabel.IP_ADDRESS,
            first_seen=t0 + timedelta(minutes=2),
            last_seen=t0 + timedelta(minutes=20),
            confidence=0.94,
            evidence_ref=EV_REF_2,
            investigation_id=inv_id,
        )
    )
    assert await driver.edge_count() == 9
    assert merged_edge.first_seen == t0
    assert merged_edge.last_seen == t0 + timedelta(minutes=20)
    assert merged_edge.confidence == 0.94
    assert EV_REF_1 in merged_edge.properties["evidence_refs"]
    assert EV_REF_2 in merged_edge.properties["evidence_refs"]

    # Time-windowed subgraph query from dev_web with since=t0+1min returns active incident edges
    recent_sub = await driver.query_subgraph(
        dev_web.node_id,
        max_hops=2,
        direction="out",
        since=t0 + timedelta(minutes=1),
    )
    recent_types = {e.edge_type for e in recent_sub.edges}
    assert recent_types == {
        EdgeType.COMMUNICATES_WITH,
        EdgeType.RUNS,
        EdgeType.EXECUTED_BY,
    }
    assert user_svc.node_id in {n.node_id for n in recent_sub.nodes}

    # Hard DoS cap: max_hops > 5 rejected
    with pytest.raises(ValueError, match=r"max_hops must be in 0\.\.5"):
        await driver.query_subgraph(dev_web.node_id, max_hops=6)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_ontology_validation_and_dangling_edge_rejection() -> None:
    """Verify ontology rejects invalid endpoint pairs, bad formats, and missing endpoints."""
    driver = InMemoryGraphDriver()

    # Invalid ontology endpoint pair (Vulnerability cannot RUNS a User)
    with pytest.raises(ValidationError, match="does not permit source label"):
        GraphEdge(
            edge_type=EdgeType.RUNS,
            source_id="Vulnerability:CVE-2025-1234",
            source_label=NodeLabel.VULNERABILITY,
            target_id="User:alice",
            target_label=NodeLabel.USER,
            confidence=0.5,
            evidence_ref=EV_REF_1,
        )

    # Dangling edge rejected when endpoints are absent
    edge = GraphEdge(
        edge_type=EdgeType.RUNS,
        source_id="Device:missing-host",
        source_label=NodeLabel.DEVICE,
        target_id="Process:missing-host:1:0",
        target_label=NodeLabel.PROCESS,
        confidence=0.9,
        evidence_ref=EV_REF_1,
    )
    with pytest.raises(GraphEndpointNotFoundError, match="missing source"):
        await driver.upsert_edge(edge)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_apache_age_driver_cypher_generation_escaping_and_agtype_decoding() -> None:
    """Verify ApacheAGEGraphDriver Cypher builders, escaping, and agtype decoding."""
    t0 = datetime(2026, 12, 30, 0, 0, tzinfo=UTC)
    recorded_cypher: list[str] = []
    recorded_ddl: list[str] = []

    class _MockAgeExecutor:
        async def execute_ddl(self, statements: tuple[str, ...]) -> None:
            recorded_ddl.extend(statements)

        async def execute_cypher(
            self,
            graph_name: str,
            cypher: str,
            *,
            return_columns: tuple[str, ...],
        ) -> list[dict[str, Any]]:
            assert graph_name == "sentinel_security_graph"
            recorded_cypher.append(cypher)
            if return_columns == ("n",):
                vertex_json = json.dumps(
                    {
                        "id": 1,
                        "label": "IPAddress",
                        "properties": {
                            "node_id": "IPAddress:198.51.100.77",
                            "natural_key": "198.51.100.77",
                            "ip": "198.51.100.77",
                            "is_internal": False,
                            "reputation_score": 95.0,
                        },
                    }
                )
                return [{"n": f"{vertex_json}::vertex"}]
            if return_columns == ("r",):
                edge_json = json.dumps(
                    {
                        "id": 2,
                        "label": "COMMUNICATES_WITH",
                        "properties": {
                            "source_id": "Device:prod-web-01",
                            "source_label": "Device",
                            "target_id": "IPAddress:198.51.100.77",
                            "target_label": "IPAddress",
                            "first_seen": t0.isoformat(),
                            "last_seen": t0.isoformat(),
                            "confidence": 0.91,
                            "evidence_ref": EV_REF_1,
                        },
                    }
                )
                return [{"r": f"{edge_json}::edge"}]
            if return_columns == ("total",):
                return [{"total": "5"}]
            return []

    age = ApacheAGEGraphDriver(executor=_MockAgeExecutor())
    await age.initialize_graph()
    assert any("CREATE EXTENSION IF NOT EXISTS age" in s for s in recorded_ddl)

    # Injection-safe literal encoding neutralizes SQL $$ breakout
    assert "$$" not in cypher_literal("evil$$); DROP TABLE audit_events; --")

    ip_node = IPAddressNode(ip="198.51.100.77", is_internal=False, reputation_score=95.0)
    stored_node = await age.upsert_node(ip_node)
    assert stored_node.node_id == "IPAddress:198.51.100.77"
    assert "MERGE (n:IPAddress" in recorded_cypher[-1]

    edge = GraphEdge(
        edge_type=EdgeType.COMMUNICATES_WITH,
        source_id="Device:prod-web-01",
        source_label=NodeLabel.DEVICE,
        target_id="IPAddress:198.51.100.77",
        target_label=NodeLabel.IP_ADDRESS,
        first_seen=t0,
        last_seen=t0,
        confidence=0.91,
        evidence_ref=EV_REF_1,
    )
    stored_edge = await age.upsert_edge(edge)
    assert stored_edge.edge_type == EdgeType.COMMUNICATES_WITH
    assert "MERGE (a)-[r:COMMUNICATES_WITH]->(b)" in recorded_cypher[-1]

    sub_cypher = age.build_subgraph_cypher(
        "Device:prod-web-01",
        max_hops=3,
        direction="out",
        edge_types=(EdgeType.COMMUNICATES_WITH, EdgeType.RUNS),
        since=t0,
    )
    assert "-[r:COMMUNICATES_WITH|RUNS*1..3]->" in sub_cypher
    assert "rel.last_seen >=" in sub_cypher

    # Direct agtype decoder sanity checks
    decoded_v = decode_age_vertex(
        '{"id": 1, "label": "Domain", "properties": {"node_id": "Domain:c2.example", '
        '"natural_key": "c2.example", "fqdn": "c2.example"}}::vertex'
    )
    assert decoded_v.label == NodeLabel.DOMAIN
    decoded_e = decode_age_edge(
        json.dumps(
            {
                "id": 2,
                "label": "RUNS",
                "properties": {
                    "source_id": "Device:h1",
                    "source_label": "Device",
                    "target_id": "Process:h1:10:0",
                    "target_label": "Process",
                    "first_seen": t0.isoformat(),
                    "last_seen": t0.isoformat(),
                    "confidence": 0.99,
                    "evidence_ref": EV_REF_1,
                },
            }
        )
        + "::edge"
    )
    assert decoded_e.edge_type == EdgeType.RUNS
    assert await age.node_count() == 5
