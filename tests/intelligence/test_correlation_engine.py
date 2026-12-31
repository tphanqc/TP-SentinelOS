"""Unit tests for CorrelationEngine, confidence calibration, conflicts, and kill-chain timeline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from core.schemas.actions import BlastRadiusMetadata, ProposedAction
from core.schemas.events import AssetRef, IndicatorOfCompromise, SecurityEvent
from core.schemas.findings import AgentFinding, ObservedFact
from intelligence.correlation import (
    CorrelationEngine,
    KillChainPhase,
    TimelineReconstructor,
    calibrate_confidence,
)
from intelligence.knowledge_graph import KnowledgeGraphService

EV_NET = "sha256:" + "1" * 64
EV_TI = "sha256:" + "2" * 64
EV_EDR = "sha256:" + "3" * 64
EV_IAM = "sha256:" + "4" * 64
EV_EVT = "sha256:" + "5" * 64


@pytest.mark.unit
def test_confidence_calibration_single_source_noisy_or_and_conflict_penalty() -> None:
    """Verify Spec 05 §4.2 calibration: 0.80 single-source discount, noisy-OR, conflict penalty."""
    # Single source discounted by 0.80
    assert calibrate_confidence([0.80]) == pytest.approx(0.64)

    # Multi-source noisy-OR: 1 - (1 - 0.70) * (1 - 0.80) = 0.94
    assert calibrate_confidence([0.70, 0.80]) == pytest.approx(0.94)

    # Hard cap at 0.99 even with overwhelming sources
    assert calibrate_confidence([0.99, 0.99, 0.99]) == pytest.approx(0.99)

    # Conflict penalty reduces calibrated confidence to raise RiskEngine uncertainty U
    no_conflict = calibrate_confidence([0.85, 0.80], conflict_detected=False)
    with_conflict = calibrate_confidence([0.85, 0.80], conflict_detected=True)
    assert with_conflict < no_conflict
    assert with_conflict == pytest.approx(round(no_conflict * 0.55, 6))


@pytest.mark.unit
@pytest.mark.asyncio
async def test_multi_agent_correlation_graph_linking_timeline_and_hypothesis_segregation() -> None:
    """Correlate Network, TI, Endpoint, and Identity findings with KG upsert and kill-chain."""
    t0 = datetime(2026, 12, 30, 16, 0, tzinfo=UTC)
    inv_id = uuid4()
    kg = KnowledgeGraphService()
    engine = CorrelationEngine(knowledge_graph=kg)

    block_proposal = ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:specialist:network_security",
        tool_id="firewall.apply_block_rule",
        mode="privileged_write",
        target_resource="device:fw-prod-01",
        environment="prod",
        parameters={"dst_ip": "198.51.100.77"},
        blast_radius=BlastRadiusMetadata(
            scope_type="single_ip",
            estimated_affected_assets=1,
            reversible=True,
        ),
        rollback_hint="Remove block rule",
        justification="Block corroborated outbound C2 beacon",
    )

    f_net = AgentFinding(
        investigation_id=inv_id,
        agent_id="agent:specialist:network_security",
        agent_role="network_security",
        summary="Periodic malicious C2 beacon from host:prod-web-01 to 198.51.100.77.",
        observed_facts=(
            ObservedFact(
                statement="Outbound C2 beacon from host:prod-web-01 to 198.51.100.77 every 60s",
                evidence_refs=(EV_NET,),
                source_tool="zeek.flow.read",
                observed_at=t0 + timedelta(seconds=120),
            ),
        ),
        evidence_refs=(EV_NET,),
        inferred_conclusions=("Active C2 channel established",),
        confidence=0.80,
        unverified_hypotheses=("Attacker may have deployed secondary persistence via cron",),
        recommended_actions=(block_proposal,),
    )

    f_ti = AgentFinding(
        investigation_id=inv_id,
        agent_id="agent:specialist:threat_intelligence",
        agent_role="threat_intelligence",
        summary="OpenCTI confirms 198.51.100.77 and c2.evil.example as malicious Cobalt Strike.",
        observed_facts=(
            ObservedFact(
                statement="198.51.100.77 linked to malicious Cobalt Strike domain c2.evil.example",
                evidence_refs=(EV_TI,),
                source_tool="opencti.ioc.lookup",
                observed_at=t0 + timedelta(seconds=130),
            ),
        ),
        evidence_refs=(EV_TI,),
        inferred_conclusions=("Known hostile infrastructure",),
        confidence=0.85,
        unverified_hypotheses=("Campaign may be operated by UNC-999",),
    )

    f_edr = AgentFinding(
        investigation_id=inv_id,
        agent_id="agent:specialist:endpoint_security",
        agent_role="endpoint_security",
        summary="Malicious unsigned process executed on host:prod-web-01 by svc_backup.",
        observed_facts=(
            ObservedFact(
                statement=(
                    "Process payload.bin executed on host:prod-web-01 connecting to 198.51.100.77"
                ),
                evidence_refs=(EV_EDR,),
                source_tool="wazuh.process.list",
                observed_at=t0 + timedelta(seconds=30),
            ),
        ),
        evidence_refs=(EV_EDR,),
        inferred_conclusions=("Host process compromise confirmed",),
        confidence=0.82,
        unverified_hypotheses=("Attacker may have deployed secondary persistence via cron",),
    )

    f_iam = AgentFinding(
        investigation_id=inv_id,
        agent_id="agent:specialist:identity_security",
        agent_role="identity_security",
        summary="Unauthorized privilege escalation observed for svc_backup on host:prod-web-01.",
        observed_facts=(
            ObservedFact(
                statement="Suspicious sudo privilege escalation by svc_backup on host:prod-web-01",
                evidence_refs=(EV_IAM,),
                source_tool="identity.login.analyze",
                observed_at=t0 + timedelta(seconds=60),
            ),
        ),
        evidence_refs=(EV_IAM,),
        inferred_conclusions=("Service account abused for elevated access",),
        confidence=0.78,
        unverified_hypotheses=(),
    )

    initial_event = SecurityEvent(
        source_integration="suricata",
        event_type="exploit.inbound",
        title="Inbound CVE-2025-1234 exploit attempt against prod-web-01",
        severity="high",
        raw_payload_hash=EV_EVT,
        indicators=(
            IndicatorOfCompromise(ioc_type="ip", value="198.51.100.77", direction="inbound"),
        ),
        assets=(AssetRef(asset_id="prod-web-01", asset_type="server"),),
        occurred_at=t0,
        metadata={"investigation_id": str(inv_id)},
    )

    summary = await engine.correlate(
        investigation_id=inv_id,
        findings=[f_net, f_ti, f_edr, f_iam],
        events=[initial_event],
        incident_title="Prod Web C2 Compromise",
        now=t0 + timedelta(seconds=200),
    )

    # 1. Corroborated multi-source confidence boosted above any individual finding!
    assert summary.conflict_detected is False
    assert summary.independent_corroboration_count >= 3
    assert summary.composite_confidence > 0.95

    ip_assess = next(a for a in summary.entity_assessments if a.entity_key == "ip:198.51.100.77")
    assert ip_assess.independent_source_count == 3
    assert ip_assess.polarity_consensus == "malicious"
    assert ip_assess.calibrated_confidence > 0.95

    # 2. Unverified hypotheses strictly segregated from verified facts and timeline!
    hyp_texts = {h.hypothesis for h in summary.unverified_hypotheses}
    assert "Attacker may have deployed secondary persistence via cron" in hyp_texts
    assert "Campaign may be operated by UNC-999" in hyp_texts
    timeline_text = " ".join(e.summary for e in summary.timeline.entries)
    assert "secondary persistence via cron" not in timeline_text
    assert "UNC-999" not in timeline_text

    # 3. Second-by-second chronological kill-chain timeline reconstructed in exact order
    assert summary.timeline.total_verified_entries == 5
    timestamps = [e.timestamp for e in summary.timeline.entries]
    assert timestamps == sorted(timestamps)
    assert summary.timeline.phases_observed[:4] == (
        KillChainPhase.INITIAL_ACCESS,
        KillChainPhase.EXECUTION,
        KillChainPhase.PRIVILEGE_ESCALATION,
        KillChainPhase.COMMAND_AND_CONTROL,
    )

    # 4. Knowledge Graph automatically linked corroborated entities to SecurityIncident
    assert summary.graph_nodes_upserted >= 5
    assert summary.graph_edges_upserted >= 4
    related = await kg.find_related_incidents("198.51.100.77", max_hops=2)
    assert len(related) == 1
    assert related[0].incident_node.natural_key == str(inv_id)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_conflicting_specialist_findings_flagged_preserved_and_cross_inv_rejected() -> None:
    """Verify conflicting TI vs Endpoint findings flag conflict and preserve both artifacts."""
    t0 = datetime(2026, 12, 30, 16, 0, tzinfo=UTC)
    inv_id = uuid4()
    engine = CorrelationEngine()

    ti_malicious = AgentFinding(
        investigation_id=inv_id,
        agent_id="agent:specialist:threat_intelligence",
        agent_role="threat_intelligence",
        summary="Threat feed flags 203.0.113.55 as malicious C2 host.",
        observed_facts=(
            ObservedFact(
                statement="IP 203.0.113.55 listed as malicious C2 infrastructure",
                evidence_refs=(EV_TI,),
                source_tool="opencti.ioc.lookup",
                observed_at=t0,
            ),
        ),
        evidence_refs=(EV_TI,),
        inferred_conclusions=("Suspected C2 traffic",),
        confidence=0.85,
    )
    edr_benign = AgentFinding(
        investigation_id=inv_id,
        agent_id="agent:specialist:endpoint_security",
        agent_role="endpoint_security",
        summary="Endpoint confirms 203.0.113.55 is a benign signed updater (false positive).",
        observed_facts=(
            ObservedFact(
                statement="Binary contacting 203.0.113.55 is a signed updater allowlisted benign",
                evidence_refs=(EV_EDR,),
                source_tool="wazuh.binary.verify",
                observed_at=t0 + timedelta(seconds=5),
            ),
        ),
        evidence_refs=(EV_EDR,),
        inferred_conclusions=("Likely false positive CDN IP reuse",),
        confidence=0.82,
    )

    summary = await engine.correlate(
        investigation_id=inv_id,
        findings=[ti_malicious, edr_benign],
        now=t0 + timedelta(seconds=10),
    )

    assert summary.conflict_detected is True
    assert len(summary.conflicts) == 1
    conflict = summary.conflicts[0]
    assert conflict.entity_key == "ip:203.0.113.55"
    assert conflict.malicious_sources == ("threat_intelligence",)
    assert conflict.benign_sources == ("endpoint_security",)
    # Both evidence references preserved — neither silently discarded!
    assert EV_TI in conflict.evidence_refs
    assert EV_EDR in conflict.evidence_refs
    # Confidence penalized due to conflict
    assert summary.composite_confidence < 0.60

    # Cross-investigation finding contamination is hard-rejected
    foreign_finding = AgentFinding(
        investigation_id=uuid4(),
        agent_id="agent:specialist:network_security",
        agent_role="network_security",
        summary="Foreign finding",
        observed_facts=(),
        evidence_refs=(),
        confidence=0.4,
    )
    with pytest.raises(ValueError, match="Cross-investigation finding rejected"):
        await engine.correlate(
            investigation_id=inv_id,
            findings=[ti_malicious, foreign_finding],
        )

    # TimelineReconstructor deduplicates identical same-second observations
    tl = TimelineReconstructor().reconstruct(
        investigation_id=inv_id,
        findings=[ti_malicious, ti_malicious],
    )
    assert tl.total_verified_entries == 1
