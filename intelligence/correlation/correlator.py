"""Multi-agent Evidence Correlation Engine merging specialist findings and Knowledge Graph."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.actions import ProposedAction
from core.schemas.events import SecurityEvent
from core.schemas.findings import AgentFinding, ObservedFact
from intelligence.correlation.scoring import (
    AssessmentPolarity,
    CorrelatedEntityAssessment,
    EvidenceSignal,
    calibrate_confidence,
    classify_polarity,
    extract_entities_from_text,
)
from intelligence.correlation.timeline import IncidentTimeline, TimelineReconstructor
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    DomainNode,
    EdgeType,
    GraphEdge,
    IPAddressNode,
    NodeLabel,
    SecurityIncidentNode,
    UserNode,
    VulnerabilityNode,
)
from intelligence.knowledge_graph.service import KnowledgeGraphService


class EvidenceConflict(BaseModel):
    """Explicitly preserved conflict when independent specialist agents disagree."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entity_key: str
    malicious_sources: tuple[str, ...]
    benign_sources: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    reason: str


class CorrelatedHypothesis(BaseModel):
    """Unverified hypothesis kept strictly segregated from verified facts and timelines."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hypothesis: str = Field(min_length=1, max_length=2048)
    proposed_by_agents: tuple[str, ...] = Field(min_length=1)


class CorrelatedInvestigationSummary(BaseModel):
    """Synthesized multi-agent investigation dossier produced by `CorrelationEngine`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    title: str
    contributing_agents: tuple[str, ...] = ()
    contributing_roles: tuple[str, ...] = ()
    composite_confidence: float = Field(ge=0.0, le=1.0)
    independent_corroboration_count: int = Field(default=0, ge=0)
    conflict_detected: bool = False
    conflicts: tuple[EvidenceConflict, ...] = ()
    entity_assessments: tuple[CorrelatedEntityAssessment, ...] = ()
    verified_facts: tuple[ObservedFact, ...] = ()
    unverified_hypotheses: tuple[CorrelatedHypothesis, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    recommended_actions: tuple[ProposedAction, ...] = ()
    timeline: IncidentTimeline
    graph_nodes_upserted: int = Field(default=0, ge=0)
    graph_edges_upserted: int = Field(default=0, ge=0)
    correlated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _is_internal_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


class CorrelationEngine:
    """Merges parallel specialist `AgentFinding`s, updates Knowledge Graph, and builds timeline."""

    def __init__(
        self,
        *,
        knowledge_graph: KnowledgeGraphService | None = None,
        timeline_reconstructor: TimelineReconstructor | None = None,
    ) -> None:
        self._kg = knowledge_graph
        self._timeline = timeline_reconstructor or TimelineReconstructor()

    async def correlate(
        self,
        *,
        investigation_id: UUID,
        findings: Sequence[AgentFinding],
        events: Sequence[SecurityEvent] = (),
        incident_title: str = "Correlated Security Investigation",
        now: datetime | None = None,
    ) -> CorrelatedInvestigationSummary:
        """Synthesize specialist findings and events into a confidence-calibrated summary."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)

        for finding in findings:
            if finding.investigation_id != investigation_id:
                msg = (
                    f"Cross-investigation finding rejected: finding {finding.finding_id} "
                    f"belongs to {finding.investigation_id}, expected {investigation_id}"
                )
                raise ValueError(msg)

        # 1. Collect deduplicated verified facts, evidence refs, hypotheses, and actions
        verified_facts: list[ObservedFact] = []
        seen_fact_keys: set[tuple[str, str]] = set()
        all_evidence_refs: list[str] = []
        hypotheses_map: dict[str, set[str]] = {}
        recommended_actions: list[ProposedAction] = []
        seen_action_digests: set[str] = set()
        entity_signals: dict[
            tuple[Literal["ip", "domain", "cve", "device", "user"], str],
            list[EvidenceSignal],
        ] = {}

        for finding in findings:
            for ref in finding.evidence_refs:
                if ref not in all_evidence_refs:
                    all_evidence_refs.append(ref)

            finding_polarity = classify_polarity(
                f"{finding.summary} {' '.join(finding.inferred_conclusions)}"
            )

            for fact in finding.observed_facts:
                fkey = (fact.source_tool.strip().lower(), " ".join(fact.statement.lower().split()))
                if fkey not in seen_fact_keys:
                    seen_fact_keys.add(fkey)
                    verified_facts.append(fact)

                fact_polarity = classify_polarity(fact.statement)
                effective_polarity: AssessmentPolarity = (
                    fact_polarity if fact_polarity != "neutral" else finding_polarity
                )

                extracted = extract_entities_from_text(
                    f"{fact.statement} {finding.summary}"
                )
                for etype, norm_val in extracted:
                    entity_signals.setdefault((etype, norm_val), []).append(
                        EvidenceSignal(
                            source_agent=finding.agent_id,
                            source_role=finding.agent_role,
                            source_tool=fact.source_tool,
                            raw_confidence=finding.confidence,
                            polarity=effective_polarity,
                            evidence_refs=fact.evidence_refs,
                            statement=fact.statement,
                        )
                    )

            # Strictly segregate unverified_hypotheses from verified_facts & timeline!
            for hyp in finding.unverified_hypotheses:
                cleaned_hyp = hyp.strip()
                if cleaned_hyp:
                    hypotheses_map.setdefault(cleaned_hyp, set()).add(finding.agent_id)

            for action in finding.recommended_actions:
                digest = action.canonical_digest(action.proposed_by)
                if digest not in seen_action_digests:
                    seen_action_digests.add(digest)
                    recommended_actions.append(action)

        # Also harvest raw payload hashes from SecurityEvents
        for event in events:
            meta_inv = event.metadata.get("investigation_id")
            if meta_inv is not None and str(meta_inv) != str(investigation_id):
                continue
            if event.raw_payload_hash not in all_evidence_refs:
                all_evidence_refs.append(event.raw_payload_hash)

        # 2. Calibrate entity confidence & detect corroboration vs. conflicts
        assessments: list[CorrelatedEntityAssessment] = []
        conflicts: list[EvidenceConflict] = []

        for (etype, norm_val), signals in sorted(entity_signals.items()):
            # Collapse multiple facts from the SAME specialist role by taking max raw confidence
            role_best: dict[str, EvidenceSignal] = {}
            for sig in signals:
                prev = role_best.get(sig.source_role)
                if prev is None or sig.raw_confidence > prev.raw_confidence:
                    role_best[sig.source_role] = sig

            independent_signals = list(role_best.values())
            malicious_roles = sorted(
                {s.source_role for s in independent_signals if s.polarity == "malicious"}
            )
            benign_roles = sorted(
                {s.source_role for s in independent_signals if s.polarity == "benign"}
            )
            conflict = bool(malicious_roles and benign_roles)

            if len(malicious_roles) >= len(benign_roles) and malicious_roles:
                consensus: AssessmentPolarity = "malicious"
                agreeing = tuple(malicious_roles)
                conflicting = tuple(benign_roles)
                primary_confs = [
                    s.raw_confidence for s in independent_signals if s.polarity == "malicious"
                ]
            elif benign_roles:
                consensus = "benign"
                agreeing = tuple(benign_roles)
                conflicting = tuple(malicious_roles)
                primary_confs = [
                    s.raw_confidence for s in independent_signals if s.polarity == "benign"
                ]
            else:
                consensus = "neutral"
                agreeing = tuple(sorted(role_best.keys()))
                conflicting = ()
                primary_confs = [s.raw_confidence for s in independent_signals]

            calibrated = calibrate_confidence(primary_confs, conflict_detected=conflict)
            merged_refs = tuple(
                sorted({ref for sig in signals for ref in sig.evidence_refs})
            )
            entity_key = f"{etype}:{norm_val}"

            assessments.append(
                CorrelatedEntityAssessment(
                    entity_key=entity_key,
                    entity_type=etype,
                    normalized_value=norm_val,
                    calibrated_confidence=calibrated,
                    independent_source_count=len(independent_signals),
                    conflict_detected=conflict,
                    polarity_consensus=consensus,
                    agreeing_sources=agreeing,
                    conflicting_sources=conflicting,
                    evidence_refs=merged_refs,
                    signals=tuple(signals),
                )
            )
            if conflict:
                conflicts.append(
                    EvidenceConflict(
                        entity_key=entity_key,
                        malicious_sources=tuple(malicious_roles),
                        benign_sources=tuple(benign_roles),
                        evidence_refs=merged_refs,
                        reason=(
                            f"Conflicting specialist assessments on '{entity_key}': "
                            f"malicious={malicious_roles} vs benign={benign_roles}"
                        ),
                    )
                )

        assessments.sort(
            key=lambda a: (a.independent_source_count, a.calibrated_confidence, a.entity_key),
            reverse=True,
        )

        # 3. Compute overall composite investigation confidence
        any_conflict = len(conflicts) > 0
        per_role_conf: dict[str, float] = {}
        for finding in findings:
            prev_c = per_role_conf.get(finding.agent_role, 0.0)
            per_role_conf[finding.agent_role] = max(prev_c, finding.confidence)

        if assessments:
            top_corroboration = max(a.independent_source_count for a in assessments)
        else:
            top_corroboration = len(per_role_conf)

        composite_confidence = calibrate_confidence(
            list(per_role_conf.values()),
            conflict_detected=any_conflict,
        )

        # 4. Upsert corroborated entities & incident relationships into KnowledgeGraphService
        nodes_upserted = 0
        edges_upserted = 0
        if self._kg is not None and (assessments or findings):
            incident_node = SecurityIncidentNode(
                investigation_id=str(investigation_id),
                title=incident_title,
                severity="high" if composite_confidence >= 0.7 else "medium",
                created_at=ts,
            )
            await self._kg.upsert_node(incident_node)
            nodes_upserted += 1

            for assessment in assessments:
                if not assessment.evidence_refs:
                    continue
                primary_ref = assessment.evidence_refs[0]
                node_id: str | None = None
                node_label: NodeLabel | None = None

                if assessment.entity_type == "ip":
                    ip_n = IPAddressNode(
                        ip=assessment.normalized_value,
                        is_internal=_is_internal_ip(assessment.normalized_value),
                        reputation_score=(
                            round(assessment.calibrated_confidence * 100.0, 2)
                            if assessment.polarity_consensus == "malicious"
                            else 0.0
                        ),
                    )
                    await self._kg.upsert_node(ip_n)
                    node_id, node_label = ip_n.node_id, NodeLabel.IP_ADDRESS
                elif assessment.entity_type == "domain":
                    dom_n = DomainNode(
                        fqdn=assessment.normalized_value,
                        reputation_score=(
                            round(assessment.calibrated_confidence * 100.0, 2)
                            if assessment.polarity_consensus == "malicious"
                            else 0.0
                        ),
                    )
                    await self._kg.upsert_node(dom_n)
                    node_id, node_label = dom_n.node_id, NodeLabel.DOMAIN
                elif assessment.entity_type == "device":
                    dev_n = DeviceNode(asset_id=assessment.normalized_value)
                    await self._kg.upsert_node(dev_n)
                    node_id, node_label = dev_n.node_id, NodeLabel.DEVICE
                elif assessment.entity_type == "user":
                    usr_n = UserNode(
                        principal_id=assessment.normalized_value,
                        username=assessment.normalized_value,
                    )
                    await self._kg.upsert_node(usr_n)
                    node_id, node_label = usr_n.node_id, NodeLabel.USER
                elif assessment.entity_type == "cve":
                    vuln_n = VulnerabilityNode(
                        cve_id=assessment.normalized_value,
                        cvss_score=7.5,
                    )
                    await self._kg.upsert_node(vuln_n)
                    node_id, node_label = vuln_n.node_id, NodeLabel.VULNERABILITY

                if node_id is not None and node_label is not None:
                    nodes_upserted += 1
                    if node_label != NodeLabel.VULNERABILITY:
                        await self._kg.upsert_edge(
                            GraphEdge(
                                edge_type=EdgeType.ASSOCIATED_WITH,
                                source_id=node_id,
                                source_label=node_label,
                                target_id=incident_node.node_id,
                                target_label=NodeLabel.SECURITY_INCIDENT,
                                first_seen=ts,
                                last_seen=ts,
                                confidence=assessment.calibrated_confidence,
                                evidence_ref=primary_ref,
                                investigation_id=investigation_id,
                            )
                        )
                        edges_upserted += 1

        # 5. Reconstruct verified second-by-second kill-chain timeline
        timeline = self._timeline.reconstruct(
            investigation_id=investigation_id,
            events=events,
            findings=findings,
        )

        segregated_hypotheses = tuple(
            CorrelatedHypothesis(
                hypothesis=hyp_text,
                proposed_by_agents=tuple(sorted(agents)),
            )
            for hyp_text, agents in sorted(hypotheses_map.items())
        )

        return CorrelatedInvestigationSummary(
            investigation_id=investigation_id,
            title=incident_title,
            contributing_agents=tuple(sorted({f.agent_id for f in findings})),
            contributing_roles=tuple(sorted({f.agent_role for f in findings})),
            composite_confidence=composite_confidence,
            independent_corroboration_count=top_corroboration,
            conflict_detected=any_conflict,
            conflicts=tuple(conflicts),
            entity_assessments=tuple(assessments),
            verified_facts=tuple(verified_facts),
            unverified_hypotheses=segregated_hypotheses,
            evidence_refs=tuple(sorted(set(all_evidence_refs))),
            recommended_actions=tuple(recommended_actions),
            timeline=timeline,
            graph_nodes_upserted=nodes_upserted,
            graph_edges_upserted=edges_upserted,
            correlated_at=ts,
        )
