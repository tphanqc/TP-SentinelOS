"""Sandboxed Threat Actor Enrichment skill mapping TTPs, campaigns, and IOC overlap."""

from __future__ import annotations

import hashlib
import json
from typing import Any

_LOCAL_ACTOR_PROFILES: dict[str, dict[str, Any]] = {
    "apt-midnight": {
        "canonical_name": "APT-Midnight",
        "aliases": ["Operation Midnight Beacon", "UNC-Midnight"],
        "motivation": "espionage_and_financial",
        "sophistication": "advanced",
        "target_sectors": ["technology", "financial", "cloud_infrastructure"],
        "mitre_techniques": ["T1190", "T1059.004", "T1548.003", "T1071.001", "T1041"],
        "known_infrastructure": ["198.51.100.77", "c2.evil.example", "cdn.shadow.example"],
        "summary": (
            "Targets internet-facing Linux servers with Cobalt Strike beacons and lateral SSH."
        ),
        "confidence": 0.90,
    },
    "unc-404": {
        "canonical_name": "UNC-404",
        "aliases": ["Credential Spray Wave"],
        "motivation": "initial_access_broker",
        "sophistication": "intermediate",
        "target_sectors": ["enterprise", "saas"],
        "mitre_techniques": ["T1110", "T1078", "T1021.004"],
        "known_infrastructure": ["203.0.113.44"],
        "summary": "Automated SSH/RDP credential stuffing and access monetization cluster.",
        "confidence": 0.84,
    },
}


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _lookup_local_profile(query: str) -> dict[str, Any] | None:
    norm = query.strip().lower()
    if norm in _LOCAL_ACTOR_PROFILES:
        return _LOCAL_ACTOR_PROFILES[norm]
    for profile in _LOCAL_ACTOR_PROFILES.values():
        if profile["canonical_name"].lower() == norm:
            return profile
        if any(str(alias).lower() == norm for alias in profile["aliases"]):
            return profile
    return None


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Enrich a threat actor or campaign with MITRE TTPs and observed IOC overlap."""
    query = str(inputs["actor_or_campaign"]).strip()
    if not query:
        msg = "actor_or_campaign must not be blank"
        raise ValueError(msg)

    raw_obs = inputs.get("observed_indicators")
    observed = (
        [str(x).strip().lower() for x in raw_obs if isinstance(x, str) and x.strip()]
        if isinstance(raw_obs, list)
        else []
    )
    opencti_data = inputs.get("opencti_data")

    sources: list[str] = []
    evidence: list[dict[str, Any]] = []
    canonical_name = query
    aliases: list[str] = []
    mitre: list[str] = []
    known_infra: list[str] = []
    target_sectors: list[str] = []
    motivation = "unknown"
    sophistication = "unknown"
    summary = ""
    confidence = 0.35

    local = _lookup_local_profile(query)
    if local is not None:
        sources.append("local_actor_kb")
        canonical_name = str(local["canonical_name"])
        aliases.extend(str(a) for a in local["aliases"])
        mitre.extend(str(t) for t in local["mitre_techniques"])
        known_infra.extend(str(i).lower() for i in local["known_infrastructure"])
        target_sectors.extend(str(s) for s in local["target_sectors"])
        motivation = str(local["motivation"])
        sophistication = str(local["sophistication"])
        summary = str(local["summary"])
        confidence = float(local["confidence"])
        evidence.append(
            {"source": "local_actor_kb", "digest": _digest({"query": query, "profile": local})}
        )

    if isinstance(opencti_data, dict) and bool(opencti_data.get("found", False)):
        sources.append("opencti")
        for t in opencti_data.get("mitre_techniques", []):
            if isinstance(t, str) and t not in mitre:
                mitre.append(t)
        for camp in opencti_data.get("campaigns", []):
            if isinstance(camp, dict):
                cname = str(camp.get("name") or "")
                if cname and cname not in aliases and cname.lower() != canonical_name.lower():
                    aliases.append(cname)
                for t in camp.get("mitre_techniques", []):
                    if isinstance(t, str) and t not in mitre:
                        mitre.append(t)
        ind_val = opencti_data.get("indicator_value")
        if isinstance(ind_val, str) and ind_val.strip():
            low_ind = ind_val.strip().lower()
            if low_ind not in known_infra:
                known_infra.append(low_ind)
        confidence = max(confidence, float(opencti_data.get("confidence", 0.80)))
        ev_hash = str(opencti_data.get("evidence_digest") or _digest(opencti_data))
        evidence.append({"source": "opencti", "digest": ev_hash})

    matched = bool(sources)
    overlapping_iocs = sorted(set(observed) & set(known_infra))
    if overlapping_iocs:
        confidence = min(0.99, confidence + 0.05)

    if not evidence:
        evidence.append(
            {
                "source": "threat_actor_enrichment",
                "digest": _digest({"query": query, "matched": False}),
            }
        )

    recommendations: list[str] = []
    if matched:
        if mitre:
            recommendations.append(
                f"Hunt endpoint and network logs for MITRE ATT&CK techniques: {', '.join(mitre)}."
            )
        if overlapping_iocs:
            recommendations.append(
                f"High-confidence actor attribution supported by overlapping IOCs: "
                f"{', '.join(overlapping_iocs)}."
            )
        else:
            recommendations.append(
                f"Check Knowledge Graph for indirect links to {canonical_name} infrastructure."
            )
    else:
        recommendations.append(
            f"No threat actor profile found for '{query}'; track as unattributed activity cluster."
        )

    return {
        "findings": [
            {
                "query": query,
                "canonical_name": canonical_name,
                "matched": matched,
                "aliases": aliases,
                "motivation": motivation,
                "sophistication": sophistication,
                "target_sectors": target_sectors,
                "mitre_techniques": mitre,
                "known_infrastructure": known_infra,
                "overlapping_indicators": overlapping_iocs,
                "summary": summary or f"No profile found for threat actor '{query}'.",
                "sources": sources,
            }
        ],
        "evidence": evidence,
        "confidence": round(min(0.99, confidence), 4),
        "recommendations": recommendations,
    }
