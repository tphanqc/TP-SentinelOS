"""Sandboxed IP Reputation security skill backed by OpenCTI and local reputation feeds."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any

_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_LOCAL_IP_REPUTATION: dict[str, dict[str, Any]] = {
    "198.51.100.77": {
        "reputation_score": 95.0,
        "categories": ["c2", "cobalt-strike", "bulletproof-hosting"],
        "asn": 64512,
        "org": "Hostile Bulletproof Transit",
        "country": "XX",
        "is_tor_exit": False,
        "confidence": 0.92,
    },
    "203.0.113.44": {
        "reputation_score": 82.0,
        "categories": ["ssh-brute-force", "scanner"],
        "asn": 64513,
        "org": "Unverified VPS Provider",
        "country": "YY",
        "is_tor_exit": True,
        "confidence": 0.86,
    },
    "192.0.2.50": {
        "reputation_score": 5.0,
        "categories": ["cdn", "benign"],
        "asn": 13335,
        "org": "Verified Public CDN",
        "country": "US",
        "is_tor_exit": False,
        "confidence": 0.90,
    },
}


def _is_internal(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(addr in net for net in _INTERNAL_NETS)


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Evaluate IPv4/IPv6 reputation score, scope, categories, and risk tier."""
    addr = ipaddress.ip_address(str(inputs["ip_address"]).strip())
    ip_str = str(addr)
    internal = _is_internal(addr)

    opencti_data = inputs.get("opencti_data")
    local_override = inputs.get("local_feed")

    score = 0.0
    categories: list[str] = []
    sources: list[str] = []
    evidence: list[dict[str, Any]] = []
    asn: int | None = None
    org = ""
    country = ""
    is_tor = False
    confidence = 0.40

    if internal:
        categories.append("internal_rfc1918")
        sources.append("address_classifier")
        confidence = 0.95

    feed_record = _LOCAL_IP_REPUTATION.get(ip_str)
    if isinstance(local_override, dict) and isinstance(local_override.get(ip_str), dict):
        feed_record = local_override[ip_str]

    if feed_record is not None:
        sources.append("local_reputation_feed")
        score = max(score, float(feed_record.get("reputation_score", 0.0)))
        for cat in feed_record.get("categories", []):
            if isinstance(cat, str) and cat not in categories:
                categories.append(cat)
        asn = int(feed_record["asn"]) if feed_record.get("asn") is not None else None
        org = str(feed_record.get("org") or "")
        country = str(feed_record.get("country") or "")
        is_tor = bool(feed_record.get("is_tor_exit", False))
        confidence = max(confidence, float(feed_record.get("confidence", 0.80)))
        evidence.append(
            {
                "source": "local_reputation_feed",
                "digest": _digest({"ip": ip_str, "feed": feed_record}),
            }
        )

    if isinstance(opencti_data, dict) and bool(opencti_data.get("found", False)):
        sources.append("opencti")
        score = max(score, float(opencti_data.get("reputation_score", 0.0)))
        for lbl in opencti_data.get("labels", []):
            if isinstance(lbl, str) and lbl not in categories:
                categories.append(lbl)
        confidence = max(confidence, float(opencti_data.get("confidence", 0.80)))
        ev_hash = str(opencti_data.get("evidence_digest") or _digest(opencti_data))
        evidence.append({"source": "opencti", "digest": ev_hash})

    if not evidence:
        evidence.append(
            {
                "source": "ip_reputation",
                "digest": _digest({"ip": ip_str, "internal": internal, "score": score}),
            }
        )

    if internal:
        verdict = "internal"
        risk_tier = "low"
    elif score >= 75.0:
        verdict = "malicious"
        risk_tier = "high"
    elif score >= 40.0 or is_tor:
        verdict = "suspicious"
        risk_tier = "medium"
    elif "benign" in categories:
        verdict = "benign"
        risk_tier = "low"
    else:
        verdict = "unknown"
        risk_tier = "low"

    recommendations: list[str] = []
    if verdict == "malicious":
        recommendations.append(
            f"Inspect Zeek/Suricata flows to {ip_str} and stage egress containment if active."
        )
    elif verdict == "suspicious":
        recommendations.append(f"Correlate {ip_str} connections against endpoint process activity.")
    elif verdict == "internal":
        recommendations.append(
            f"{ip_str} is an internal address; investigate via AssetInventory and lateral graphs."
        )
    else:
        recommendations.append(f"No adverse reputation for {ip_str}; continue baseline monitoring.")

    return {
        "findings": [
            {
                "ip_address": ip_str,
                "ip_version": addr.version,
                "is_internal": internal,
                "verdict": verdict,
                "risk_tier": risk_tier,
                "reputation_score": round(score, 2),
                "categories": categories,
                "asn": asn,
                "org": org,
                "country": country,
                "is_tor_exit": is_tor,
                "sources": sources,
            }
        ],
        "evidence": evidence,
        "confidence": round(min(0.99, confidence), 4),
        "recommendations": recommendations,
    }
