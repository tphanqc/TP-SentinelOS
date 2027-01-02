"""Sandboxed Domain Analysis skill detecting DGA entropy, tunneling, homographs & C2 feeds."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from typing import Any

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$")
_SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {"top", "xyz", "click", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "ru"}
)

_LOCAL_DOMAIN_FEED: dict[str, dict[str, Any]] = {
    "c2.evil.example": {
        "reputation_score": 94.0,
        "categories": ["c2", "cobalt-strike"],
        "confidence": 0.92,
    },
    "cdn.shadow.example": {
        "reputation_score": 86.0,
        "categories": ["c2-redirector", "fast-flux"],
        "confidence": 0.85,
    },
    "exfil.bad.example": {
        "reputation_score": 91.0,
        "categories": ["exfiltration", "malicious"],
        "confidence": 0.89,
    },
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Analyze a domain for DGA entropy, DNS tunneling, punycode, and threat intelligence hits."""
    dom = str(inputs["domain"]).strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        msg = f"Invalid FQDN domain: {inputs['domain']!r}"
        raise ValueError(msg)

    opencti_data = inputs.get("opencti_data")
    raw_dns = inputs.get("dns_records")
    dns_records: list[Any] = raw_dns if isinstance(raw_dns, list) else []

    labels = dom.split(".")
    tld = labels[-1]
    sld = labels[-2] if len(labels) >= 2 else dom
    subdomains = labels[:-2]
    longest_label = max(len(lbl) for lbl in labels)

    # Compute Shannon entropy over the SLD and leftmost subdomain
    sld_entropy = round(_shannon_entropy(sld), 4)
    sub_entropy = round(_shannon_entropy(subdomains[0]), 4) if subdomains else 0.0
    max_entropy = max(sld_entropy, sub_entropy)

    signals: list[str] = []
    score = 0.0

    if any(lbl.startswith("xn--") for lbl in labels):
        signals.append("punycode_idn_homograph_risk")
        score += 35.0
    if tld in _SUSPICIOUS_TLDS:
        signals.append(f"high_abuse_tld:{tld}")
        score += 20.0
    if max_entropy >= 3.8 and longest_label >= 12:
        signals.append("high_entropy_dga_candidate")
        score += 40.0
    if longest_label >= 32 or len(labels) >= 5:
        signals.append("dns_tunneling_label_anomaly")
        score += 35.0

    sources: list[str] = ["lexical_heuristics"]
    evidence: list[dict[str, Any]] = []
    confidence = 0.65

    local_hit = _LOCAL_DOMAIN_FEED.get(dom)
    if local_hit is not None:
        sources.append("local_domain_feed")
        score = max(score, float(local_hit["reputation_score"]))
        for cat in local_hit["categories"]:
            signals.append(f"feed:{cat}")
        confidence = max(confidence, float(local_hit["confidence"]))
        evidence.append(
            {"source": "local_domain_feed", "digest": _digest({"domain": dom, "hit": local_hit})}
        )

    if isinstance(opencti_data, dict) and bool(opencti_data.get("found", False)):
        sources.append("opencti")
        score = max(score, float(opencti_data.get("reputation_score", 0.0)))
        for lbl in opencti_data.get("labels", []):
            if isinstance(lbl, str):
                signals.append(f"opencti:{lbl}")
        confidence = max(confidence, float(opencti_data.get("confidence", 0.80)))
        ev_hash = str(opencti_data.get("evidence_digest") or _digest(opencti_data))
        evidence.append({"source": "opencti", "digest": ev_hash})

    score = min(100.0, score)
    if not evidence:
        evidence.append(
            {
                "source": "domain_analysis",
                "digest": _digest({"domain": dom, "signals": signals, "score": score}),
            }
        )

    if score >= 70.0:
        verdict = "malicious"
    elif score >= 35.0:
        verdict = "suspicious"
    else:
        verdict = "benign"

    recommendations: list[str] = []
    if verdict == "malicious":
        recommendations.append(
            f"Block DNS resolution and egress traffic to {dom} via governed policy workflow."
        )
    elif verdict == "suspicious":
        recommendations.append(
            f"Inspect Zeek dns.log queries and TLS SNI sessions referencing {dom}."
        )
    else:
        recommendations.append(f"Domain {dom} shows low lexical and threat-intel risk.")

    return {
        "findings": [
            {
                "domain": dom,
                "tld": tld,
                "label_count": len(labels),
                "longest_label_len": longest_label,
                "sld_entropy": sld_entropy,
                "max_label_entropy": max_entropy,
                "risk_score": round(score, 2),
                "verdict": verdict,
                "signals": signals,
                "dns_record_count": len(dns_records),
                "sources": sources,
            }
        ],
        "evidence": evidence,
        "confidence": round(min(0.99, confidence), 4),
        "recommendations": recommendations,
    }
