"""Unit tests for OpenSearchConnector and real-time AlertIngestionPipeline."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from core.event_bus.memory_bus import InMemoryEventBus
from core.event_bus.subjects import Subjects
from core.storage.asset_inventory import AssetInventory, AssetRecord
from core.storage.evidence_store import EvidenceStore
from integrations.base import ConnectorConfig
from integrations.ingestion import (
    AlertIngestionPipeline,
    WebhookAuthError,
    compute_webhook_signature,
)
from integrations.opensearch import (
    AggregationSpec,
    FieldFilter,
    OpenSearchConnector,
    OpenSearchQuery,
    OpenSearchQueryError,
)
from intelligence.knowledge_graph import KnowledgeGraphService
from intelligence.knowledge_graph.ontology import NodeLabel
from security.secrets.vault_adapter import EncryptedLocalSecretsProvider

# ---------------------------------------------------------------------------
# OpenSearchConnector Tests (DSL-Injection Safety, Queries, Aggs, Pagination)
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_opensearch_dsl_injection_protection_and_bounds() -> None:
    """Verify strict index allowlist, safe field validation, and parameterized DSL compilation."""
    config = ConnectorConfig(
        connector_id="opensearch-soc",
        integration_type="opensearch",
        base_url="https://opensearch.internal:9200",
    )
    os_conn = OpenSearchConnector(config)

    # 1. Unsafe / non-allowlisted indices rejected
    for bad_index in ("*", "_all", "../_cluster", "wazuh-alerts-*,secrets-*", "payroll-data"):
        with pytest.raises(OpenSearchQueryError):
            os_conn.resolve_index(bad_index)

    # 2. Unsafe field names / Painless script attempts rejected by Pydantic validation
    for bad_field in ("script", "rule.id; DROP", "data.$where", "__proto__", "agent.*"):
        with pytest.raises(ValidationError):
            FieldFilter(field=bad_field, op="eq", value="x")

    with pytest.raises(ValidationError):
        AggregationSpec(name="bad_agg", agg_type="terms", field="src_ip", size=500)

    with pytest.raises(ValidationError):
        AggregationSpec(
            name="bad_hist",
            agg_type="date_histogram",
            field="@timestamp",
            calendar_interval="1s",
        )

    # 3. Malicious injection string inside filter VALUE remains safely bound as a literal term
    injection_val = '*" } , "script": {"source": "Runtime.getRuntime().exec(\'id\')"}'
    q = OpenSearchQuery(
        index="wazuh",
        filters=(FieldFilter(field="agent.name", op="eq", value=injection_val),),
        page_size=25,
    )
    dsl = os_conn.build_dsl(q)
    assert "script" not in dsl
    assert dsl["query"] == {"bool": {"filter": [{"term": {"agent.name": injection_val}}]}}

    # 4. Excessive pagination caps rejected
    with pytest.raises(OpenSearchQueryError):
        await os_conn.search_paginated(q, max_pages=100)
    with pytest.raises(OpenSearchQueryError):
        await os_conn.search_paginated(q, max_total_hits=50_000)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_opensearch_soc_queries_aggregations_and_bounded_pagination() -> None:
    """Exercise Wazuh/Suricata/Zeek/Auth queries, terms aggs, search_after pagination & Evidence."""
    secrets = EncryptedLocalSecretsProvider()
    secrets.set_secret("opensearch/api_key", "os-secret-key-123")
    evidence = EvidenceStore()
    inv_id = uuid4()

    seen_requests: list[tuple[str, dict[str, Any] | None]] = []

    def mock_opensearch(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "ApiKey os-secret-key-123"
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen_requests.append((path, body))

        if path == "/_cluster/health":
            return httpx.Response(200, json={"status": "green"})

        if path == "/wazuh-alerts-*/_search":
            assert body is not None
            # Support multi-page search_after pagination test
            search_after = body.get("search_after")
            if search_after is None:
                hits = [
                    {
                        "_index": "wazuh-alerts-2027.01",
                        "_id": "doc-1",
                        "_source": {"rule": {"id": "100210", "level": 13}},
                        "sort": [1735689600000, "doc-1"],
                    },
                    {
                        "_index": "wazuh-alerts-2027.01",
                        "_id": "doc-2",
                        "_source": {"rule": {"id": "5402", "level": 12}},
                        "sort": [1735689500000, "doc-2"],
                    },
                ]
            else:
                assert search_after == [1735689500000, "doc-2"]
                hits = [
                    {
                        "_index": "wazuh-alerts-2027.01",
                        "_id": "doc-3",
                        "_source": {"rule": {"id": "5763", "level": 10}},
                        "sort": [1735689400000, "doc-3"],
                    }
                ]
            return httpx.Response(
                200,
                json={"took": 4, "hits": {"total": {"value": 3}, "hits": hits}},
            )

        if path == "/suricata-eve-*/_search":
            return httpx.Response(
                200,
                json={
                    "took": 3,
                    "hits": {
                        "total": {"value": 2},
                        "hits": [
                            {
                                "_index": "suricata-eve-2027.01",
                                "_id": "s-1",
                                "_source": {"event_type": "alert", "dest_ip": "198.51.100.77"},
                                "sort": [1735689600000, "s-1"],
                            }
                        ],
                    },
                    "aggregations": {
                        "top_values": {
                            "buckets": [
                                {"key": "198.51.100.77", "doc_count": 42},
                                {"key": "203.0.113.44", "doc_count": 11},
                            ]
                        }
                    },
                },
            )

        if path in {"/zeek-*/_search", "/auth-logs-*/_search"}:
            return httpx.Response(
                200,
                json={
                    "took": 2,
                    "hits": {
                        "total": {"value": 1},
                        "hits": [
                            {
                                "_index": path.strip("/").split("/")[0],
                                "_id": "k-1",
                                "_source": {"matched": True},
                                "sort": [1735689600000, "k-1"],
                            }
                        ],
                    },
                },
            )

        return httpx.Response(404)

    config = ConnectorConfig(
        connector_id="opensearch-soc",
        integration_type="opensearch",
        base_url="https://opensearch.internal:9200",
        secret_refs={"api_key": "opensearch/api_key"},
        rate_limit_rps=100.0,
        rate_limit_burst=100,
    )

    async with OpenSearchConnector(
        config,
        secrets_provider=secrets,
        evidence_store=evidence,
        transport=httpx.MockTransport(mock_opensearch),
    ) as os_conn:
        health = await os_conn.health_check()
        assert health.status == "healthy"

        # SOC index helpers
        w_res = await os_conn.search_wazuh_alerts(
            agent_name="prod-web-01", min_rule_level=10, investigation_id=inv_id
        )
        assert w_res.total_hits == 3
        assert len(w_res.hits) == 2
        assert evidence.exists(w_res.evidence_digest)

        s_res = await os_conn.search_suricata_events(
            eve_type="alert", dest_ip="198.51.100.77", investigation_id=inv_id
        )
        assert s_res.index == "suricata-eve-*"
        assert len(s_res.hits) == 1

        z_res = await os_conn.search_zeek_logs(
            log_type="dns", domain="c2.evil.example", investigation_id=inv_id
        )
        assert z_res.index == "zeek-*"
        assert len(z_res.hits) == 1

        a_res = await os_conn.search_auth_logs(
            username="svc_backup", outcome="failure", investigation_id=inv_id
        )
        assert a_res.index == "auth-logs-*"
        assert len(a_res.hits) == 1

        # Terms aggregation helper
        top_ips, agg_digest = await os_conn.aggregate_top_values(
            "suricata", field="dest_ip", size=5, investigation_id=inv_id
        )
        assert top_ips == [("198.51.100.77", 42), ("203.0.113.44", 11)]
        assert evidence.exists(agg_digest)

        # Bounded search_after pagination across 2 pages -> returns all 3 docs cleanly
        paginated = await os_conn.search_paginated(
            OpenSearchQuery(index="wazuh", page_size=2),
            max_pages=5,
            max_total_hits=10,
            investigation_id=inv_id,
        )
        assert [h.doc_id for h in paginated] == ["doc-1", "doc-2", "doc-3"]


# ---------------------------------------------------------------------------
# AlertIngestionPipeline Tests (Webhooks, Dedup Bursts, Cross-Source, Stream)
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_alert_pipeline_webhook_hmac_burst_dedup_cross_source_and_stream() -> None:
    """Verify HMAC auth, burst deduplication, cross-source KG correlation, and stream listener."""
    inventory = AssetInventory()
    inventory.upsert(
        AssetRecord(
            asset_id="prod-web-01",
            kind="server",
            name="prod-web-01",
            hostname="prod-web-01.corp.internal",
            environment="prod",
            criticality_score=90,
            owner="secops",
            ip_addresses=("10.10.20.15",),
        )
    )
    kg = KnowledgeGraphService()
    evidence = EvidenceStore()
    bus = InMemoryEventBus()
    webhook_secret = "whsec_test_sentinel_hmac_key"

    ingested_bus_msgs: list[dict[str, Any]] = []

    async def _on_ingested(ctx: Any) -> None:
        ingested_bus_msgs.append(ctx.message.payload)
        await ctx.ack()

    await bus.subscribe(Subjects.ALERTS_INGESTED, _on_ingested)

    pipeline = AlertIngestionPipeline(
        event_bus=bus,
        knowledge_graph=kg,
        evidence_store=evidence,
        asset_inventory=inventory,
        environment="prod",
        dedup_window_seconds=300.0,
        correlate_across_sources=True,
        webhook_secret=webhook_secret,
    )

    t0 = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)

    def _suricata_burst_alert(sec_offset: int, flow_id: int) -> dict[str, Any]:
        return {
            "timestamp": (t0 + timedelta(seconds=sec_offset)).isoformat(),
            "flow_id": flow_id,
            "event_type": "alert",
            "src_ip": "10.10.20.15",
            "src_port": 51000 + sec_offset,
            "dest_ip": "198.51.100.77",
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature_id": 2034881,
                "signature": "ET MALWARE Cobalt Strike C2 Beacon",
                "category": "A Network Trojan was detected",
                "severity": 1,
            },
            "tls": {"sni": "c2.evil.example"},
        }

    # 1. Webhook HMAC signature enforcement
    first_raw = json.dumps(_suricata_burst_alert(0, 1001), sort_keys=True).encode("utf-8")
    with pytest.raises(WebhookAuthError, match="Missing"):
        await pipeline.ingest_webhook("suricata", first_raw)
    with pytest.raises(WebhookAuthError, match="Invalid"):
        await pipeline.ingest_webhook("suricata", first_raw, signature="sha256=" + "0" * 64)
    assert pipeline.metrics().rejected_webhooks == 2

    # 2. Noisy burst of 5 Suricata alerts within 40s -> 1 cluster, 1 bus publish, 5 evidence records
    valid_sig = compute_webhook_signature(first_raw, webhook_secret)
    out0 = await pipeline.ingest_webhook("suricata", first_raw, signature=valid_sig)
    assert out0.is_new_cluster is True
    assert out0.published_to_bus is True
    assert len(ingested_bus_msgs) == 1

    for idx in range(1, 5):
        raw_item = json.dumps(_suricata_burst_alert(idx * 10, 1001 + idx), sort_keys=True).encode(
            "utf-8"
        )
        sig = compute_webhook_signature(raw_item, webhook_secret)
        out = await pipeline.ingest_webhook("suricata", raw_item, signature=sig)
        assert out.is_new_cluster is False
        assert out.deduplicated is True
        assert out.published_to_bus is False
        assert out.cluster.cluster_id == out0.cluster.cluster_id
        assert out.cluster.event_count == idx + 1

    # Still only 1 published event despite 5 noisy burst alerts!
    assert len(ingested_bus_msgs) == 1
    assert pipeline.metrics().deduplicated_burst_events == 4

    # 3. Cross-source Wazuh alert for SAME host + C2 IP merges into same cluster & escalates
    wazuh_c2_alert: dict[str, Any] = {
        "id": "w-9001",
        "timestamp": (t0 + timedelta(seconds=60)).isoformat(),
        "rule": {
            "id": "100210",
            "level": 15,  # Critical -> escalates cluster from high -> critical!
            "description": "Unsigned binary communicating with known C2 198.51.100.77",
            "groups": ["audit", "sysmon"],
            "mitre": {"id": ["T1059.004"]},
        },
        "agent": {"id": "001", "name": "prod-web-01", "ip": "10.10.20.15"},
        "data": {
            "dstip": "198.51.100.77",
            "srcuser": "svc_backup",
            "process": {"pid": 4421, "name": "/opt/staging/loader"},
        },
    }
    wazuh_bytes = json.dumps(wazuh_c2_alert, sort_keys=True).encode("utf-8")
    wazuh_sig = compute_webhook_signature(wazuh_bytes, webhook_secret)
    out_wazuh = await pipeline.ingest_webhook("wazuh", wazuh_bytes, signature=wazuh_sig)

    assert out_wazuh.is_new_cluster is False
    assert out_wazuh.cross_source_merged is True
    assert out_wazuh.severity_escalated is True
    assert out_wazuh.published_to_bus is True
    assert out_wazuh.cluster.cluster_id == out0.cluster.cluster_id
    assert out_wazuh.cluster.event_count == 6
    assert out_wazuh.cluster.highest_severity == "critical"
    assert set(out_wazuh.cluster.sources) == {"suricata", "wazuh"}
    assert len(out_wazuh.cluster.evidence_digests) == 6
    assert len(ingested_bus_msgs) == 2

    # Knowledge Graph populated with correlated Device, IP, Domain, Process, User
    assert (await kg.get_node("Device:prod-web-01")) is not None
    assert (await kg.get_node("IPAddress:198.51.100.77")) is not None
    assert (await kg.get_node("Domain:c2.evil.example")) is not None
    sub = await kg.query_subgraph("Device:prod-web-01", max_hops=2)
    assert {NodeLabel.DEVICE, NodeLabel.IP_ADDRESS, NodeLabel.DOMAIN, NodeLabel.PROCESS}.issubset(
        {n.label for n in sub.nodes}
    )

    # 4. EventBus stream subscription processes raw alerts automatically (unauthenticated bus pipe)
    stream_pipeline = AlertIngestionPipeline(
        event_bus=bus,
        knowledge_graph=kg,
        evidence_store=evidence,
        asset_inventory=inventory,
        environment="prod",
    )
    sub_handle = await stream_pipeline.subscribe_stream(subject="sentinel.raw.alerts.>")
    try:
        # Publish a new alert for a different target onto the raw stream
        raw_stream_alert = _suricata_burst_alert(900, 9999)
        raw_stream_alert["dest_ip"] = "203.0.113.55"
        raw_stream_alert["tls"] = {"sni": "exfil.bad.example"}
        await bus.publish(
            "sentinel.raw.alerts.suricata",
            raw_stream_alert,
            headers={"alert_source": "suricata"},
        )
        assert stream_pipeline.metrics().total_received == 1
        assert stream_pipeline.metrics().clusters_created == 1
        assert len(ingested_bus_msgs) == 3
        assert (await kg.get_node("IPAddress:203.0.113.55")) is not None
    finally:
        await sub_handle.unsubscribe()
