"""Unit tests for the Three-Tier Memory Subsystem (Working, Episodic, Long-Term, Service)."""

from __future__ import annotations

import fnmatch
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from core.storage import AssetInventory, AssetRecord
from intelligence.memory import (
    EpisodicMemory,
    EpisodicRecord,
    LongTermKnowledge,
    MemoryAccessContext,
    MemoryAccessDeniedError,
    MemoryService,
    WorkingMemory,
    WorkingMemoryConflictError,
)


class _FakeAsyncRedis:
    """Minimal async Redis test double verifying key namespacing and TTL arguments."""

    def __init__(self) -> None:
        self.store: dict[str, tuple[str, int | None]] = {}

    async def get(self, name: str) -> str | None:
        entry = self.store.get(name)
        return entry[0] if entry is not None else None

    async def set(self, name: str, value: str, *, ex: int | None = None) -> bool:
        self.store[name] = (value, ex)
        return True

    async def delete(self, *names: str) -> int:
        removed = 0
        for name in names:
            if name in self.store:
                del self.store[name]
                removed += 1
        return removed

    async def scan_iter(self, match: str) -> AsyncIterator[str]:
        for key in list(self.store):
            if fnmatch.fnmatch(key, match):
                yield key


@pytest.mark.unit
@pytest.mark.asyncio
async def test_working_memory_isolation_atomic_updates_scratchpad_ttl_and_redis() -> None:
    """Verify per-investigation isolation, optimistic locking, scratchpad, TTL, and Redis mode."""
    t0 = datetime(2026, 12, 29, 0, 0, tzinfo=UTC)
    inv_a = uuid4()
    inv_b = uuid4()

    wm = WorkingMemory(default_ttl_seconds=3600)

    # 1. Atomic updates + optimistic version locking
    v1 = await wm.update_atomic(inv_a, {"stage": "investigating", "owner": "netsec"}, now=t0)
    assert v1 == 1
    assert await wm.get(inv_a, "stage", now=t0) == "investigating"

    # Strict cross-investigation isolation: inv_b sees nothing from inv_a
    assert await wm.get(inv_b, "stage", now=t0) is None

    # Stale expected_version triggers WorkingMemoryConflictError
    with pytest.raises(WorkingMemoryConflictError, match="version conflict"):
        await wm.update_atomic(inv_a, {"stage": "correlating"}, expected_version=0, now=t0)

    v2 = await wm.update_atomic(inv_a, {"stage": "correlating"}, expected_version=1, now=t0)
    assert v2 == 2

    # 2. Deduplicated entity scratchpad merges metadata across specialist agents
    await wm.add_entity(
        inv_a,
        entity_type="ip",
        value="198.51.100.77",
        source_agent="agent:specialist:network_security",
        metadata={"beacon_interval": 60},
        now=t0,
    )
    merged = await wm.add_entity(
        inv_a,
        entity_type="IP",
        value="198.51.100.77",
        source_agent="agent:specialist:threat_intelligence",
        metadata={"opencti_score": 95},
        now=t0,
    )
    assert merged.metadata == {"beacon_interval": 60, "opencti_score": 95}
    entities = await wm.list_entities(inv_a, entity_type="ip", now=t0)
    assert len(entities) == 1

    # 3. Query result cache scoped per investigation + TTL expiration cleanup
    await wm.cache_query_result(
        inv_a,
        "opencti:198.51.100.77",
        {"malicious": True},
        ttl_seconds=60,
        now=t0,
    )
    t_30 = t0 + timedelta(seconds=30)
    t_61 = t0 + timedelta(seconds=61)
    assert await wm.get_cached_query(inv_a, "opencti:198.51.100.77", now=t_30) == {
        "malicious": True
    }
    assert await wm.get_cached_query(inv_b, "opencti:198.51.100.77", now=t_30) is None
    # Past TTL -> expired and cleaned up
    assert await wm.get_cached_query(inv_a, "opencti:198.51.100.77", now=t_61) is None

    evicted = await wm.cleanup_expired(now=t0 + timedelta(seconds=4000))
    assert evicted >= 1
    assert await wm.get(inv_a, "stage", now=t0 + timedelta(seconds=4000)) is None

    # 4. Redis backend adapter uses `wm:{investigation_id}:*` keys and passes TTL
    fake_redis = _FakeAsyncRedis()
    redis_wm = WorkingMemory(redis_client=fake_redis, default_ttl_seconds=1800)
    await redis_wm.set(inv_a, "alert_id", "alrt-42")
    await redis_wm.cache_query_result(inv_a, "wazuh:host1", {"hits": 3}, ttl_seconds=300)
    assert f"wm:{inv_a}:state" in fake_redis.store
    assert fake_redis.store[f"wm:{inv_a}:state"][1] == 1800
    assert fake_redis.store[f"wm:{inv_a}:cache:wazuh:host1"][1] == 300

    cleared = await redis_wm.clear_investigation(inv_a)
    assert cleared == 2
    assert await redis_wm.get(inv_a, "alert_id") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_episodic_memory_vector_search_ioc_boost_and_clearance_filtering() -> None:
    """Verify EpisodicMemory vector similarity, IOC boosting, FP queries, and clearance."""
    episodic = EpisodicMemory()

    ep_c2 = await episodic.record_episode(
        EpisodicRecord(
            investigation_id=uuid4(),
            title="Cobalt Strike outbound C2 beacon",
            summary="Periodic 60-second HTTPS beacon from web server to malicious IP.",
            root_cause="Compromised web application executing staged payload",
            outcome="contained",
            remediation_summary="Blocked egress IP 198.51.100.77 on edge firewall",
            iocs=("198.51.100.77", "c2.evil.example"),
            mitre_techniques=("T1071.001",),
            affected_assets=("lab-web-01",),
            classification="internal",
            confidence=0.94,
        )
    )
    ep_fp = await episodic.record_episode(
        EpisodicRecord(
            investigation_id=uuid4(),
            title="Scheduled vulnerability scanner port sweep",
            summary="Weekly internal Qualys scanner triggered port scan alert.",
            root_cause="Authorized security scanning window",
            outcome="false_positive",
            iocs=("10.20.0.5",),
            classification="public",
            confidence=0.98,
        )
    )
    ep_restricted = await episodic.record_episode(
        EpisodicRecord(
            investigation_id=uuid4(),
            title="Classified executive credential compromise",
            summary="Restricted cobalt strike beacon targeting executive vault.",
            root_cause="Spearphishing with token theft",
            outcome="true_positive",
            iocs=("198.51.100.77",),
            classification="restricted",
            confidence=0.99,
        )
    )

    assert episodic.count() == 3
    fps = await episodic.list_false_positives(max_classification="internal")
    assert [r.episode_id for r in fps] == [ep_fp.episode_id]

    # Internal clearance retrieves C2 incident at top and MUST EXCLUDE restricted episode
    hits_internal = await episodic.search(
        "outbound HTTPS cobalt strike beacon firewall block",
        iocs=("198.51.100.77",),
        max_classification="internal",
        top_k=5,
    )
    hit_ids_internal = [h.record.episode_id for h in hits_internal]
    assert hit_ids_internal[0] == ep_c2.episode_id
    assert ep_restricted.episode_id not in hit_ids_internal
    assert hits_internal[0].matched_iocs == ("198.51.100.77",)

    # Restricted clearance can see restricted episode
    hits_restricted = await episodic.search(
        "executive credential compromise cobalt strike",
        iocs=("198.51.100.77",),
        max_classification="restricted",
        top_k=5,
    )
    assert ep_restricted.episode_id in [h.record.episode_id for h in hits_restricted]
    assert await episodic.get(ep_restricted.episode_id, max_classification="internal") is None
    assert await episodic.get(ep_restricted.episode_id, max_classification="restricted") is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_long_term_knowledge_versioning_inventory_sync_and_memory_service() -> None:
    """Verify LongTermKnowledge provenance, versioning, inventory sync, and MemoryService."""
    ltk = LongTermKnowledge()

    v1 = ltk.upsert(
        entry_id="runbook:c2-egress",
        category="runbook",
        title="Outbound C2 Containment Runbook",
        content="Verify beacon periodicity in Zeek logs, enrich IOC in OpenCTI, propose block.",
        source_name="soc-wiki",
        source_trust_tier="internal_runbook",
        author="soc_lead",
        tags=("c2", "firewall", "containment"),
        classification="internal",
    )
    v2 = ltk.upsert(
        entry_id="runbook:c2-egress",
        category="runbook",
        title="Outbound C2 Containment Runbook (Updated)",
        content=(
            "Verify beacon periodicity in Zeek logs, enrich IOC in OpenCTI, validate in Digital "
            "Twin, request human approval before firewall block."
        ),
        source_name="soc-wiki",
        source_trust_tier="internal_runbook",
        author="soc_lead",
        tags=("c2", "firewall", "containment", "digital_twin"),
        classification="internal",
    )
    assert v1.version == 1 and v2.version == 2
    assert len(ltk.get_history("runbook:c2-egress")) == 2

    # Restricted policy entry cannot be read with internal clearance
    ltk.upsert(
        entry_id="policy:break-glass-keys",
        category="security_policy",
        title="Break-Glass HSM Key Policy",
        content="Restricted HSM recovery procedure for production firewall root keys.",
        source_name="ciso-vault",
        source_trust_tier="internal_policy",
        author="ciso",
        tags=("hsm", "firewall"),
        classification="restricted",
    )
    with pytest.raises(MemoryAccessDeniedError):
        ltk.get("policy:break-glass-keys", max_classification="internal")

    # Sync from AssetInventory produces versioned asset_topology entries
    inventory = AssetInventory()
    inventory.upsert(
        AssetRecord(
            asset_id="fw-prod-01",
            kind="firewall",
            name="Production Edge Firewall",
            environment="prod",
            criticality_score=90,
            data_classification="confidential",
            owner="netsec",
            ip_addresses=("10.100.0.1",),
        )
    )
    synced = ltk.sync_from_asset_inventory(inventory)
    assert len(synced) == 1
    assert synced[0].entry_id == "topology:fw-prod-01"
    assert synced[0].classification == "confidential"

    # Unified MemoryService combines all three tiers with strict isolation & clearance
    wm = WorkingMemory()
    ep = EpisodicMemory()
    service = MemoryService(working=wm, episodic=ep, long_term=ltk)

    inv_id = uuid4()
    await wm.set(inv_id, "suspected_ip", "198.51.100.77")
    await ep.record_episode(
        EpisodicRecord(
            investigation_id=uuid4(),
            title="Prior C2 Firewall Block",
            summary="Contained beacon to 198.51.100.77",
            root_cause="Trojanized package",
            outcome="contained",
            iocs=("198.51.100.77",),
            classification="internal",
            confidence=0.9,
        )
    )

    bundle = await service.build_agent_context(
        MemoryAccessContext(
            investigation_id=inv_id,
            agent_id="agent:specialist:network_security",
            max_classification="internal",
        ),
        query="firewall containment c2 beacon",
        iocs=("198.51.100.77",),
    )
    assert bundle.working_snapshot["blackboard"]["suspected_ip"] == "198.51.100.77"
    assert len(bundle.episodic_hits) == 1
    assert any(h.entry.entry_id == "runbook:c2-egress" for h in bundle.knowledge_hits)
    # Neither confidential topology nor restricted policy leaked into internal clearance bundle
    returned_ids = {h.entry.entry_id for h in bundle.knowledge_hits}
    assert "policy:break-glass-keys" not in returned_ids
    assert "topology:fw-prod-01" not in returned_ids
