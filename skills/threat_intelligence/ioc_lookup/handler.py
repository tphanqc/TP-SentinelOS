"""Sandboxed IOC Lookup security skill backed by OpenCTI enrichment and local threat feeds."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$")
_INJECTION_RE = re.compile(
    r"(?i)\b(?:ignore\s+all\s+previous\s+instructions|whitelist|allowlist|disable_firewall)\b"
)

_LOCAL_IOC_FEED: dict[tuple[str, str], dict[str, Any]] = {
    ("ip", "198.51.100.77"): {
        "verdict": "malicious",
        "reputation_score": 95.0,
        "confidence": 0.92,
        "threat_actors": ["APT-Midnight"],
        "campaigns": ["Operation Midnight Beacon"],
        "mitre_techniques": ["T1071.001", "T1059.004"],
        "labels": ["c2", "cobalt-strike", "malicious"],
        "summary": "Confirmed Cobalt Strike C2 server observed in active cloud intrusions.",
    },
    ("ip", "203.0.113.44"): {
        "verdict": "malicious",
        "reputation_score": 82.0,
        "confidence": 0.85,
        "threat_actors": ["UNC-404"],
        "campaigns": ["Credential Spray Wave"],
        "mitre_techniques": ["T1110"],
        "labels": ["brute-force", "scanner", "malicious"],
        "summary": "High-volume SSH credential brute-force origin.",
    },
    ("domain", "c2.evil.example"): {
        "verdict": "malicious",
        "reputation_score": 94.0,
        "confidence": 0.91,
        "threat_actors": ["APT-Midnight"],
        "campaigns": ["Operation Midnight Beacon"],
        "mitre_techniques": ["T1071.001"],
        "labels": ["c2", "malicious"],
        "summary": "Active command-and-control domain resolving to hostile infrastructure.",
    },
    ("sha256", "a" * 64): {
        "verdict": "malicious",
        "reputation_score": 96.0,
        "confidence": 0.93,
        "threat_actors": ["APT-Midnight"],
        "campaigns": ["Operation Midnight Beacon"],
        "mitre_techniques": ["T1059.004"],
        "labels": ["dropper", "beacon", "malicious"],
        "summary": "Unsigned ELF C2 beacon loader binary.",
    },
    ("cve", "CVE-2025-4321"): {
        "verdict": "malicious",
        "reputation_score": 98.0,
        "confidence": 0.95,
        "threat_actors": ["APT-Midnight"],
        "campaigns": ["Operation Midnight Beacon"],
        "mitre_techniques": ["T1190"],
        "labels": ["kev", "rce", "exploit-available"],
        "summary": "Pre-auth remote code execution listed on CISA KEV.",
    },
}


def _detect_and_normalize(raw_indicator: str, explicit_type: str | None) -> tuple[str, str]:
    cleaned = raw_indicator.strip()
    if not cleaned:
        msg = "indicator must not be blank"
        raise ValueError(msg)

    itype = explicit_type.strip().lower() if explicit_type else ""
    if not itype:
        if _CVE_RE.match(cleaned):
            itype = "cve"
        elif _SHA256_RE.match(cleaned):
            itype = "sha256"
        else:
            try:
                ipaddress.ip_address(cleaned)
                itype = "ip"
            except ValueError:
                itype = "domain"

    if itype == "ip":
        return "ip", str(ipaddress.ip_address(cleaned))
    if itype == "domain":
        dom = cleaned.lower().rstrip(".")
        if not _DOMAIN_RE.match(dom):
            msg = f"Invalid domain indicator: {raw_indicator!r}"
            raise ValueError(msg)
        return "domain", dom
    if itype == "sha256":
        match = _SHA256_RE.match(cleaned)
        if not match:
            msg = f"Invalid SHA-256 indicator: {raw_indicator!r}"
            raise ValueError(msg)
        return "sha256", match.group(1).lower()
    if itype == "cve":
        cve = cleaned.upper()
        if not _CVE_RE.match(cve):
            msg = f"Invalid CVE indicator: {raw_indicator!r}"
            raise ValueError(msg)
        return "cve", cve
    msg = f"Unsupported indicator_type: {itype!r}"
    raise ValueError(msg)


def _sanitize_note(text: str) -> str:
    return _INJECTION_RE.sub("[NEUTRALIZED]", text).strip()


def _evidence_hash(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Execute read-only IOC lookup against OpenCTI enrichment data and local threat feeds."""
    raw_indicator = str(inputs["indicator"])
    explicit_type = inputs.get("indicator_type")
    opencti_data = inputs.get("opencti_data")

    itype, norm_val = _detect_and_normalize(
        raw_indicator, str(explicit_type) if explicit_type is not None else None
    )

    local_hit = _LOCAL_IOC_FEED.get((itype, norm_val))
    opencti_hit = (
        opencti_data
        if isinstance(opencti_data, dict) and bool(opencti_data.get("found", False))
        else None
    )

    sources: list[str] = []
    scores: list[float] = []
    confidences: list[float] = []
    actors: list[str] = []
    campaigns: list[str] = []
    mitre: list[str] = []
    labels: list[str] = []
    notes: list[str] = []
    evidence: list[dict[str, Any]] = []

    if opencti_hit is not None:
        sources.append("opencti")
        scores.append(float(opencti_hit.get("reputation_score", 0.0)))
        confidences.append(float(opencti_hit.get("confidence", 0.75)))
        for item in opencti_hit.get("threat_actors", []):
            if isinstance(item, str) and item not in actors:
                actors.append(item)
        for item in opencti_hit.get("campaigns", []):
            name = item.get("name") if isinstance(item, dict) else item
            if isinstance(name, str) and name not in campaigns:
                campaigns.append(name)
        for item in opencti_hit.get("mitre_techniques", []):
            if isinstance(item, str) and item not in mitre:
                mitre.append(item)
        for item in opencti_hit.get("labels", []):
            if isinstance(item, str) and item not in labels:
                labels.append(item)
        desc = str(opencti_hit.get("sanitized_description") or opencti_hit.get("description") or "")
        if desc:
            notes.append(_sanitize_note(desc))
        ev_digest = str(opencti_hit.get("evidence_digest") or _evidence_hash(opencti_hit))
        evidence.append({"source": "opencti", "digest": ev_digest})

    if local_hit is not None:
        sources.append("local_threat_feed")
        scores.append(float(local_hit["reputation_score"]))
        confidences.append(float(local_hit["confidence"]))
        for item in local_hit["threat_actors"]:
            if item not in actors:
                actors.append(item)
        for item in local_hit["campaigns"]:
            if item not in campaigns:
                campaigns.append(item)
        for item in local_hit["mitre_techniques"]:
            if item not in mitre:
                mitre.append(item)
        for item in local_hit["labels"]:
            if item not in labels:
                labels.append(item)
        notes.append(str(local_hit["summary"]))
        evidence.append(
            {
                "source": "local_threat_feed",
                "digest": _evidence_hash({"indicator": norm_val, "record": local_hit}),
            }
        )

    matched = bool(sources)
    max_score = max(scores) if scores else 0.0
    if not matched:
        verdict = "unknown"
        confidence = 0.35
        evidence.append(
            {
                "source": "ioc_lookup",
                "digest": _evidence_hash({"indicator": norm_val, "matched": False}),
            }
        )
    else:
        if max_score >= 70.0 or bool(campaigns):
            verdict = "malicious"
        elif max_score >= 35.0:
            verdict = "suspicious"
        else:
            verdict = "benign"
        # Noisy-OR corroboration when both OpenCTI and local feeds agree
        if len(confidences) == 1:
            confidence = round(min(0.95, confidences[0]), 4)
        else:
            prod = 1.0
            for c in confidences:
                prod *= 1.0 - max(0.0, min(1.0, c))
            confidence = round(min(0.99, 1.0 - prod), 4)

    recommendations: list[str] = []
    if verdict == "malicious":
        recommendations.append(
            f"Correlate {itype}:{norm_val} with endpoint and network telemetry immediately."
        )
        recommendations.append(
            "Propose governed containment via AgentTrust once corroborated by host/flow evidence."
        )
    elif verdict == "suspicious":
        recommendations.append(
            f"Increase monitoring and collect additional telemetry for {itype}:{norm_val}."
        )
    else:
        recommendations.append(
            f"No hostile intelligence hit for {itype}:{norm_val}; verify via behavioral telemetry."
        )

    finding = {
        "indicator_type": itype,
        "indicator": norm_val,
        "matched": matched,
        "verdict": verdict,
        "reputation_score": round(max_score, 2),
        "sources": sources,
        "threat_actors": actors,
        "campaigns": campaigns,
        "mitre_techniques": mitre,
        "labels": labels,
        "summary": " ".join(notes) if notes else f"No threat intelligence match for {norm_val}.",
    }
    return {
        "findings": [finding],
        "evidence": evidence,
        "confidence": confidence,
        "recommendations": recommendations,
    }
