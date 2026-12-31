"""Unit tests for Suricata IDS & Zeek Network Metadata Connectors and KG correlation."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from core.event_bus.memory_bus import InMemoryEventBus
from core.event_bus.subjects import Subjects
from core.storage.asset_inventory import AssetInventory, AssetRecord
from core.storage.evidence_store import EvidenceStore
from integrations.base import ConnectorConfig
from integrations.suricata import SuricataConnector
from integrations.zeek import ZeekConnector
from intelligence.knowledge_graph import KnowledgeGraphService
from intelligence.knowledge_graph.ontology import EdgeType, NodeLabel


def _build_asset_inventory() -> AssetInventory:
    inv = AssetInventory()
    inv.upsert(
        AssetRecord(
            asset_id="prod-web-01",
            kind="server",
            name="prod-web-01",
            hostname="prod-web-01.corp.internal",
            environment="prod",
            criticality_score=85,
            owner="platform-sec",
            ip_addresses=("10.10.20.15",),
        )
    )
    inv.upsert(
        AssetRecord(
            asset_id="prod-db-01",
            kind="server",
            name="prod-db-01",
            hostname="prod-db-01.corp.internal",
            environment="prod",
            criticality_score=95,
            owner="data-eng",
            ip_addresses=("10.10.30.10",),
        )
    )
    inv.upsert(
        AssetRecord(
            asset_id="prod-dc-01",
            kind="server",
            name="prod-dc-01",
            hostname="prod-dc-01.corp.internal",
            environment="prod",
            criticality_score=100,
            owner="iam-ops",
            ip_addresses=("10.10.30.5",),
        )
    )
    return inv


# ---------------------------------------------------------------------------
# Realistic Suricata EVE Fixtures
# ---------------------------------------------------------------------------

EVE_ALERT_C2: dict[str, Any] = {
    "timestamp": "2026-12-31T16:00:10.000000+0000",
    "flow_id": 918273645,
    "in_iface": "eth0",
    "event_type": "alert",
    "src_ip": "10.10.20.15",
    "src_port": 51422,
    "dest_ip": "198.51.100.77",
    "dest_port": 443,
    "proto": "TCP",
    "app_proto": "tls",
    "alert": {
        "action": "allowed",
        "gid": 1,
        "signature_id": 2034881,
        "rev": 3,
        "signature": "ET MALWARE Observed Cobalt Strike C2 Beacon (T1071.001)",
        "category": "A Network Trojan was detected",
        "severity": 1,
        "metadata": {
            "signature_severity": ["Critical"],
            "mitre_technique_id": ["T1071.001"],
        },
    },
    "tls": {
        "sni": "c2.evil.example",
        "ja3": {"hash": "72a589da586844d7f0818ce684948eea"},
        "ja3s": {"hash": "fd4bc6cea4877646ccd62f0792ec0b62"},
    },
}

EVE_TLS_RECORD: dict[str, Any] = {
    "timestamp": "2026-12-31T16:00:11.000000+0000",
    "flow_id": 918273645,
    "event_type": "tls",
    "src_ip": "10.10.20.15",
    "src_port": 51422,
    "dest_ip": "198.51.100.77",
    "dest_port": 443,
    "proto": "TCP",
    "tls": {
        "sni": "c2.evil.example",
        "version": "TLS 1.2",
        "ja3": {"hash": "72a589da586844d7f0818ce684948eea"},
        "ja3s": {"hash": "fd4bc6cea4877646ccd62f0792ec0b62"},
    },
}

EVE_DNS_RECORD: dict[str, Any] = {
    "timestamp": "2026-12-31T16:00:08.000000+0000",
    "flow_id": 918273640,
    "event_type": "dns",
    "src_ip": "10.10.20.15",
    "src_port": 53011,
    "dest_ip": "10.10.1.53",
    "dest_port": 53,
    "proto": "UDP",
    "dns": {
        "type": "answer",
        "rrname": "c2.evil.example",
        "rrtype": "A",
        "rcode": "NOERROR",
        "grouped": {"A": ["198.51.100.77"]},
    },
}

EVE_FLOW_RECORD: dict[str, Any] = {
    "timestamp": "2026-12-31T16:01:10.000000+0000",
    "flow_id": 918273645,
    "event_type": "flow",
    "src_ip": "10.10.20.15",
    "src_port": 51422,
    "dest_ip": "198.51.100.77",
    "dest_port": 443,
    "proto": "TCP",
    "flow": {
        "pkts_toserver": 42,
        "pkts_toclient": 15,
        "bytes_toserver": 128000,
        "bytes_toclient": 4200,
        "state": "closed",
    },
}


# ---------------------------------------------------------------------------
# Suricata Connector Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_suricata_connector_parses_all_eve_types_publishes_and_archives(
    tmp_path: Path,
) -> None:
    """Verify Suricata EVE alert/flow/dns/tls parsing, 5-tuple/JA3/SNI, EventBus, and Evidence."""
    inventory = _build_asset_inventory()
    evidence = EvidenceStore()
    kg = KnowledgeGraphService()
    bus = InMemoryEventBus()
    inv_id = uuid4()

    published: list[dict[str, Any]] = []

    async def _on_alert(ctx: Any) -> None:
        published.append(ctx.message.payload)
        await ctx.ack()

    await bus.subscribe(Subjects.ALERTS_INGESTED, _on_alert)

    eve_file = tmp_path / "eve.json"
    eve_file.write_text(
        "\n".join(
            [
                json.dumps(EVE_DNS_RECORD),
                "{malformed json line to verify resilience",
                json.dumps(EVE_ALERT_C2),
                json.dumps(EVE_TLS_RECORD),
                json.dumps(EVE_FLOW_RECORD),
            ]
        ),
        encoding="utf-8",
    )

    config = ConnectorConfig(
        connector_id="suricata-edge",
        integration_type="suricata",
        base_url="https://suricata.internal",
    )

    def mock_http(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"records": [EVE_ALERT_C2]})

    async with SuricataConnector(
        config,
        evidence_store=evidence,
        knowledge_graph=kg,
        asset_inventory=inventory,
        event_bus=bus,
        transport=httpx.MockTransport(mock_http),
        environment="prod",
    ) as suricata:
        bundles = await suricata.ingest_eve_file(
            eve_file,
            investigation_id=inv_id,
            sync_graph=True,
            publish_events=True,
        )
        assert len(bundles) == 4
        assert len(published) == 4

        alert_bundle = next(b for b in bundles if b.eve_type == "alert")
        assert alert_bundle.signature_id == 2034881
        assert alert_bundle.event.severity == "critical"
        assert alert_bundle.event.mitre_techniques == ("T1071.001",)
        assert alert_bundle.five_tuple.src_ip == "10.10.20.15"
        assert alert_bundle.five_tuple.dest_ip == "198.51.100.77"
        assert alert_bundle.five_tuple.dest_port == 443
        assert alert_bundle.five_tuple.proto == "TCP"
        assert alert_bundle.sni == "c2.evil.example"
        assert alert_bundle.ja3 == "72a589da586844d7f0818ce684948eea"
        assert alert_bundle.ja3s == "fd4bc6cea4877646ccd62f0792ec0b62"

        # Every archived payload passes SHA-256 tamper verification
        for bundle in bundles:
            artifact = evidence.get(bundle.event.raw_payload_hash)
            assert artifact.record.investigation_id == inv_id

        # HTTP polling endpoint also works cleanly
        polled = await suricata.poll_eve_endpoint(
            "/eve",
            investigation_id=inv_id,
            sync_graph=False,
            publish_events=False,
        )
        assert len(polled) == 1
        assert polled[0].signature_id == 2034881


# ---------------------------------------------------------------------------
# Zeek Analytics Tests (Flows, Beaconing, Exfiltration, DNS Chains, Lateral)
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_zeek_connector_behavioral_analytics_beaconing_exfil_dns_and_lateral() -> None:
    """Verify Zeek flow summaries, beaconing detection, exfil ratio, DNS chains & lateral graph."""
    inventory = _build_asset_inventory()
    evidence = EvidenceStore()
    inv_id = uuid4()
    t0 = datetime(2026, 12, 31, 16, 0, 0, tzinfo=UTC)

    # 1. Periodic C2 beaconing every 60s (+/- 1s) from prod-web-01 -> 198.51.100.77:443
    beacon_conns: list[dict[str, Any]] = []
    offsets = [0, 60, 121, 180, 239, 300]
    for idx, sec in enumerate(offsets):
        beacon_conns.append(
            {
                "ts": (t0 + timedelta(seconds=sec)).timestamp(),
                "uid": f"Cbeacon{idx}",
                "id.orig_h": "10.10.20.15",
                "id.orig_p": 50000 + idx,
                "id.resp_h": "198.51.100.77",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "duration": 0.45,
                "orig_bytes": 420,
                "resp_bytes": 280,
                "conn_state": "SF",
            }
        )

    # 2. Irregular normal web browsing (high jitter) -> must NOT flag as beaconing
    noisy_offsets = [0, 5, 190, 205, 890]
    noisy_conns = [
        {
            "ts": (t0 + timedelta(seconds=sec)).timestamp(),
            "uid": f"Cweb{idx}",
            "id.orig_h": "10.10.20.15",
            "id.orig_p": 52000 + idx,
            "id.resp_h": "192.0.2.99",
            "id.resp_p": 443,
            "proto": "tcp",
            "service": "ssl",
            "duration": 2.1,
            "orig_bytes": 1500,
            "resp_bytes": 450_000,
            "conn_state": "SF",
        }
        for idx, sec in enumerate(noisy_offsets)
    ]

    # 3. Large asymmetric outbound exfiltration upload -> 203.0.113.88:8443
    exfil_conn = {
        "ts": (t0 + timedelta(seconds=310)).timestamp(),
        "uid": "Cexfil01",
        "id.orig_h": "10.10.20.15",
        "id.orig_p": 53111,
        "id.resp_h": "203.0.113.88",
        "id.resp_p": 8443,
        "proto": "tcp",
        "service": "ssl",
        "duration": 18.5,
        "orig_bytes": 5_500_000,
        "resp_bytes": 120_000,
        "conn_state": "SF",
    }

    # 4. Internal lateral movement over SSH (22) & SMB (445) from prod-web-01
    lateral_conns = [
        {
            "ts": (t0 + timedelta(seconds=90)).timestamp(),
            "uid": "Clat01",
            "id.orig_h": "10.10.20.15",
            "id.orig_p": 49100,
            "id.resp_h": "10.10.30.10",
            "id.resp_p": 22,
            "proto": "tcp",
            "service": "ssh",
            "duration": 12.0,
            "orig_bytes": 8400,
            "resp_bytes": 14200,
            "conn_state": "SF",
        },
        {
            "ts": (t0 + timedelta(seconds=110)).timestamp(),
            "uid": "Clat02",
            "id.orig_h": "10.10.20.15",
            "id.orig_p": 49101,
            "id.resp_h": "10.10.30.5",
            "id.resp_p": 445,
            "proto": "tcp",
            "service": "smb",
            "duration": 4.2,
            "orig_bytes": 12000,
            "resp_bytes": 6000,
            "conn_state": "SF",
        },
    ]

    # 5. Multi-hop DNS CNAME -> A resolution chain
    dns_records = [
        {
            "ts": (t0 - timedelta(seconds=5)).timestamp(),
            "uid": "Cdns01",
            "id.orig_h": "10.10.20.15",
            "id.resp_h": "10.10.1.53",
            "query": "c2.evil.example",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
            "answers": ["cdn.shadow.example"],
            "TTLs": [60.0],
        },
        {
            "ts": (t0 - timedelta(seconds=4)).timestamp(),
            "uid": "Cdns02",
            "id.orig_h": "10.10.20.15",
            "id.resp_h": "10.10.1.53",
            "query": "cdn.shadow.example",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
            "answers": ["198.51.100.77"],
            "TTLs": [30.0],
        },
    ]

    config = ConnectorConfig(
        connector_id="zeek-sensor",
        integration_type="zeek",
        base_url="https://zeek.internal",
    )

    def mock_zeek(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/zeek/http":
            return httpx.Response(
                200,
                json={
                    "records": [
                        {
                            "ts": t0.timestamp(),
                            "uid": "Chttp01",
                            "id.orig_h": "10.10.20.15",
                            "id.resp_h": "198.51.100.77",
                            "id.resp_p": 80,
                            "method": "POST",
                            "host": "c2.evil.example",
                            "uri": "/checkin",
                            "status_code": 200,
                            "request_body_len": 512,
                            "response_body_len": 64,
                        }
                    ]
                },
            )
        return httpx.Response(404)

    async with ZeekConnector(
        config,
        evidence_store=evidence,
        asset_inventory=inventory,
        transport=httpx.MockTransport(mock_zeek),
        environment="prod",
    ) as zeek:
        await zeek.ingest_logs(
            "conn",
            [*beacon_conns, *noisy_conns, exfil_conn, *lateral_conns],
            investigation_id=inv_id,
            sync_graph=False,
        )
        await zeek.ingest_logs("dns", dns_records, investigation_id=inv_id, sync_graph=False)
        http_bundles = await zeek.fetch_logs("http", investigation_id=inv_id, sync_graph=False)
        assert len(http_bundles) == 1
        assert len(zeek.http_logs) == 1

        # Flow summaries
        summaries = zeek.query_flow_summaries(src_ip="10.10.20.15")
        c2_summary = next(s for s in summaries if s.dst_ip == "198.51.100.77")
        assert c2_summary.connection_count == 6
        assert c2_summary.services == ("ssl",)

        # Beaconing periodicity detection
        beacons = zeek.detect_beaconing(min_connections=4, max_jitter_ratio=0.15)
        c2_beacon = next(b for b in beacons if b.dst_ip == "198.51.100.77")
        web_beacon = next(b for b in beacons if b.dst_ip == "192.0.2.99")
        assert c2_beacon.is_beaconing is True
        assert c2_beacon.mean_interval_seconds == pytest.approx(60.0, abs=1.0)
        assert c2_beacon.periodicity_score > 0.95
        assert web_beacon.is_beaconing is False

        # Exfiltration byte-ratio detection
        exfils = zeek.detect_exfiltration(min_orig_bytes=1_000_000, min_upload_ratio=0.80)
        flagged = [e for e in exfils if e.is_suspicious_exfil]
        assert len(flagged) == 1
        assert flagged[0].dst_ip == "203.0.113.88"
        assert flagged[0].upload_ratio > 0.95

        # Multi-hop DNS resolution chain
        chains = zeek.query_dns_resolution_chains(domain="c2.evil.example")
        assert len(chains) == 1
        assert chains[0].cname_chain == ("cdn.shadow.example",)
        assert chains[0].resolved_ips == ("198.51.100.77",)
        assert chains[0].queried_by_hosts == ("10.10.20.15",)

        # Lateral connection graph
        lat = zeek.build_lateral_connection_graph(admin_ports_only=True)
        assert "prod-web-01" in lat.pivot_candidates
        assert set(lat.internal_hosts) == {"prod-web-01", "prod-db-01", "prod-dc-01"}
        assert len(lat.edges) == 2
        assert all(edge.uses_admin_port for edge in lat.edges)


# ---------------------------------------------------------------------------
# Cross-Source Suricata + Zeek Knowledge Graph Correlation Test
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_suricata_and_zeek_correlate_onto_identical_kg_nodes() -> None:
    """Verify Suricata EVE + Zeek logs merge cleanly onto identical IP, Domain & Device nodes."""
    inventory = _build_asset_inventory()
    kg = KnowledgeGraphService()
    evidence = EvidenceStore()
    inv_id = uuid4()

    suricata = SuricataConnector(
        ConnectorConfig(
            connector_id="suricata-prod",
            integration_type="suricata",
            base_url="https://suricata.internal",
        ),
        evidence_store=evidence,
        knowledge_graph=kg,
        asset_inventory=inventory,
        environment="prod",
    )
    zeek = ZeekConnector(
        ConnectorConfig(
            connector_id="zeek-prod",
            integration_type="zeek",
            base_url="https://zeek.internal",
        ),
        evidence_store=evidence,
        knowledge_graph=kg,
        asset_inventory=inventory,
        environment="prod",
    )

    # Ingest Suricata alert + DNS + TLS
    await suricata.ingest_eve_record(
        EVE_ALERT_C2, investigation_id=inv_id, sync_graph=True, publish_event=False
    )
    await suricata.ingest_eve_record(
        EVE_DNS_RECORD, investigation_id=inv_id, sync_graph=True, publish_event=False
    )

    # Ingest Zeek conn + ssl + dns for the EXACT same incident traffic
    t0 = datetime(2026, 12, 31, 16, 0, 12, tzinfo=UTC)
    await zeek.ingest_logs(
        "conn",
        [
            {
                "ts": t0.timestamp(),
                "uid": "Ccorr01",
                "id.orig_h": "10.10.20.15",
                "id.orig_p": 51422,
                "id.resp_h": "198.51.100.77",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "orig_bytes": 1200,
                "resp_bytes": 400,
            }
        ],
        investigation_id=inv_id,
        sync_graph=True,
    )
    await zeek.ingest_logs(
        "ssl",
        [
            {
                "ts": (t0 + timedelta(seconds=1)).timestamp(),
                "uid": "Ccorr01",
                "id.orig_h": "10.10.20.15",
                "id.resp_h": "198.51.100.77",
                "id.resp_p": 443,
                "server_name": "c2.evil.example",
                "version": "TLSv12",
                "ja3": "72a589da586844d7f0818ce684948eea",
            }
        ],
        investigation_id=inv_id,
        sync_graph=True,
    )

    # Assert canonical, deduplicated KG nodes shared across BOTH Suricata and Zeek!
    dev_node = await kg.get_node("Device:prod-web-01")
    ip_node = await kg.get_node("IPAddress:198.51.100.77")
    dom_node = await kg.get_node("Domain:c2.evil.example")
    assert dev_node is not None and dev_node.label == NodeLabel.DEVICE
    assert ip_node is not None and ip_node.label == NodeLabel.IP_ADDRESS
    assert dom_node is not None and dom_node.label == NodeLabel.DOMAIN

    # Confirm there is NO duplicate fallback `Device:host-10.10.20.15`
    assert await kg.get_node("Device:host-10.10.20.15") is None

    # Confirm subgraph traversal connects Device <-> IP <-> Domain via COMMUNICATES_WITH
    sub = await kg.query_subgraph("Device:prod-web-01", max_hops=2)
    node_ids = {n.node_id for n in sub.nodes}
    assert {"Device:prod-web-01", "IPAddress:198.51.100.77", "Domain:c2.evil.example"}.issubset(
        node_ids
    )
    assert any(
        e.edge_type == EdgeType.COMMUNICATES_WITH
        and e.source_id == "Device:prod-web-01"
        and e.target_id == "IPAddress:198.51.100.77"
        for e in sub.edges
    )
    assert any(
        e.edge_type == EdgeType.COMMUNICATES_WITH
        and e.source_id == "Device:prod-web-01"
        and e.target_id == "Domain:c2.evil.example"
        for e in sub.edges
    )
