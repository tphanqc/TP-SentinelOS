"""Kill-chain incident timeline reconstruction from verified events and observed facts."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.schemas.events import SecurityEvent
from core.schemas.evidence import ensure_utc_datetime
from core.schemas.findings import AgentFinding


class KillChainPhase(StrEnum):
    """Canonical MITRE ATT&CK / SOC kill-chain phases for chronological incident timelines."""

    RECONNAISSANCE = "Reconnaissance"
    INITIAL_ACCESS = "Initial Access"
    EXECUTION = "Execution"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    LATERAL_MOVEMENT = "Lateral Movement"
    COMMAND_AND_CONTROL = "Command & Control"
    EXFILTRATION = "Exfiltration"
    IMPACT = "Impact"
    UNCLASSIFIED = "Unclassified"


_PHASE_ORDER: dict[KillChainPhase, int] = {
    KillChainPhase.RECONNAISSANCE: 0,
    KillChainPhase.INITIAL_ACCESS: 1,
    KillChainPhase.EXECUTION: 2,
    KillChainPhase.PRIVILEGE_ESCALATION: 3,
    KillChainPhase.LATERAL_MOVEMENT: 4,
    KillChainPhase.COMMAND_AND_CONTROL: 5,
    KillChainPhase.EXFILTRATION: 6,
    KillChainPhase.IMPACT: 7,
    KillChainPhase.UNCLASSIFIED: 8,
}

_PHASE_KEYWORDS: tuple[tuple[KillChainPhase, tuple[str, ...]], ...] = (
    (
        KillChainPhase.EXFILTRATION,
        ("exfil", "data transfer", "large upload", "bytes_out", "archive upload"),
    ),
    (
        KillChainPhase.IMPACT,
        ("ransom", "encrypt", "wipe", "destroy", "service disruption", "defacement"),
    ),
    (
        KillChainPhase.COMMAND_AND_CONTROL,
        ("c2", "beacon", "command and control", "callback", "outbound covert", "dns tunnel"),
    ),
    (
        KillChainPhase.LATERAL_MOVEMENT,
        ("lateral", "psexec", "wmi remote", "ssh pivot", "rdp hop", "pass-the-hash"),
    ),
    (
        KillChainPhase.PRIVILEGE_ESCALATION,
        (
            "privilege escalation",
            "sudo",
            "setuid",
            "token impersonat",
            "admin group",
            "elevated",
            "iam role assume",
        ),
    ),
    (
        KillChainPhase.EXECUTION,
        (
            "process",
            "executed",
            "binary",
            "powershell",
            "bash",
            "scheduled task",
            "cron",
            "payload",
            "script",
        ),
    ),
    (
        KillChainPhase.INITIAL_ACCESS,
        (
            "initial access",
            "initial contact",
            "exploit",
            "phish",
            "brute force",
            "suspicious login",
            "cve-",
            "inbound attack",
        ),
    ),
    (
        KillChainPhase.RECONNAISSANCE,
        ("port scan", "recon", "enumeration", "sweep", "dns probe"),
    ),
)


class TimelineEntry(BaseModel):
    """Single verified, timestamped, evidence-backed incident timeline milestone."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    timestamp: datetime
    phase: KillChainPhase
    summary: str = Field(min_length=1, max_length=2048)
    source_kind: str = Field(min_length=1, max_length=32)
    sources: tuple[str, ...] = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    entities: tuple[str, ...] = ()

    @field_validator("timestamp")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class IncidentTimeline(BaseModel):
    """Chronologically ordered, deduplicated kill-chain timeline of verified facts & events."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    entries: tuple[TimelineEntry, ...] = ()
    phases_observed: tuple[KillChainPhase, ...] = ()
    start_time: datetime | None = None
    end_time: datetime | None = None
    total_verified_entries: int = Field(default=0, ge=0)


def classify_kill_chain_phase(text: str, *, event_type: str = "") -> KillChainPhase:
    """Deterministically map an event or observed fact onto a MITRE ATT&CK kill-chain phase."""
    combined = f"{event_type} {text}".lower()
    for phase, keywords in _PHASE_KEYWORDS:
        if any(kw in combined for kw in keywords):
            return phase
    return KillChainPhase.UNCLASSIFIED


class TimelineReconstructor:
    """Builds a second-by-second deduplicated kill-chain timeline strictly from verified data.

    Invariant: `unverified_hypotheses` from `AgentFinding` are NEVER included in the timeline.
    """

    def reconstruct(
        self,
        *,
        investigation_id: UUID,
        events: Sequence[SecurityEvent] = (),
        findings: Sequence[AgentFinding] = (),
    ) -> IncidentTimeline:
        """Merge normalized `SecurityEvent`s and verified `ObservedFact`s into a timeline."""
        # Deduplication bucket keyed by (epoch_second, normalized_summary)
        buckets: dict[tuple[int, str], dict[str, object]] = {}

        def _add_entry(
            *,
            ts: datetime,
            phase: KillChainPhase,
            summary: str,
            source_kind: str,
            source_name: str,
            refs: Sequence[str],
            entities: Sequence[str] = (),
        ) -> None:
            utc_ts = ensure_utc_datetime(ts)
            sec_key = int(utc_ts.timestamp())
            norm_summary = " ".join(summary.strip().lower().split())
            bucket_key = (sec_key, norm_summary)

            existing = buckets.get(bucket_key)
            if existing is None:
                buckets[bucket_key] = {
                    "timestamp": utc_ts,
                    "phase": phase,
                    "summary": summary.strip(),
                    "source_kind": source_kind,
                    "sources": [source_name],
                    "evidence_refs": list(dict.fromkeys(refs)),
                    "entities": list(dict.fromkeys(entities)),
                }
            else:
                srcs = existing["sources"]
                assert isinstance(srcs, list)
                if source_name not in srcs:
                    srcs.append(source_name)
                ev_refs = existing["evidence_refs"]
                assert isinstance(ev_refs, list)
                for r in refs:
                    if r not in ev_refs:
                        ev_refs.append(r)
                ents = existing["entities"]
                assert isinstance(ents, list)
                for ent in entities:
                    if ent not in ents:
                        ents.append(ent)
                # Prefer classified phase over UNCLASSIFIED
                if (
                    existing["phase"] == KillChainPhase.UNCLASSIFIED
                    and phase != KillChainPhase.UNCLASSIFIED
                ):
                    existing["phase"] = phase

        for event in events:
            meta_inv = event.metadata.get("investigation_id")
            if meta_inv is not None and str(meta_inv) != str(investigation_id):
                continue
            phase = classify_kill_chain_phase(
                f"{event.title} {event.summary}",
                event_type=event.event_type,
            )
            entities = [f"{ioc.ioc_type}:{ioc.value}" for ioc in event.indicators] + [
                f"{a.asset_type}:{a.asset_id}" for a in event.assets
            ]
            _add_entry(
                ts=event.occurred_at,
                phase=phase,
                summary=event.title,
                source_kind="security_event",
                source_name=event.source_integration,
                refs=(event.raw_payload_hash,),
                entities=entities,
            )

        for finding in findings:
            if finding.investigation_id != investigation_id:
                continue
            # Strictly iterate ONLY verified `observed_facts` — never `unverified_hypotheses`!
            for fact in finding.observed_facts:
                phase = classify_kill_chain_phase(fact.statement, event_type=fact.source_tool)
                _add_entry(
                    ts=fact.observed_at,
                    phase=phase,
                    summary=fact.statement,
                    source_kind="observed_fact",
                    source_name=f"{finding.agent_role}:{fact.source_tool}",
                    refs=fact.evidence_refs,
                )

        entries: list[TimelineEntry] = []
        for item in buckets.values():
            raw_sources = item["sources"]
            raw_refs = item["evidence_refs"]
            raw_entities = item["entities"]
            assert isinstance(raw_sources, list)
            assert isinstance(raw_refs, list)
            assert isinstance(raw_entities, list)
            entries.append(
                TimelineEntry(
                    timestamp=item["timestamp"],  # type: ignore[arg-type]
                    phase=item["phase"],  # type: ignore[arg-type]
                    summary=str(item["summary"]),
                    source_kind=str(item["source_kind"]),
                    sources=tuple(sorted(str(s) for s in raw_sources)),
                    evidence_refs=tuple(sorted(str(r) for r in raw_refs)),
                    entities=tuple(sorted(str(e) for e in raw_entities)),
                )
            )

        entries.sort(
            key=lambda e: (e.timestamp, _PHASE_ORDER[e.phase], e.summary),
        )

        ordered_phases: list[KillChainPhase] = []
        for entry in entries:
            if entry.phase != KillChainPhase.UNCLASSIFIED and entry.phase not in ordered_phases:
                ordered_phases.append(entry.phase)

        return IncidentTimeline(
            investigation_id=investigation_id,
            entries=tuple(entries),
            phases_observed=tuple(ordered_phases),
            start_time=entries[0].timestamp if entries else None,
            end_time=entries[-1].timestamp if entries else None,
            total_verified_entries=len(entries),
        )
