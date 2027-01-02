"""Sandboxed CVE Lookup security skill evaluating CVSS, CISA KEV, EPSS & patch urgency."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

_LOCAL_CVE_CATALOG: dict[str, dict[str, Any]] = {
    "CVE-2025-4321": {
        "cvss_score": 9.8,
        "severity": "critical",
        "kev_listed": True,
        "exploit_available": True,
        "epss_score": 0.94,
        "affected_product": "Edge Gateway TLS Parser",
        "summary": "Pre-authentication remote code execution actively exploited in the wild.",
        "confidence": 0.95,
    },
    "CVE-2025-1234": {
        "cvss_score": 8.8,
        "severity": "high",
        "kev_listed": True,
        "exploit_available": True,
        "epss_score": 0.78,
        "affected_product": "Web Application Reverse Proxy",
        "summary": "Authenticated command injection leading to host compromise.",
        "confidence": 0.92,
    },
    "CVE-2021-44228": {
        "cvss_score": 10.0,
        "severity": "critical",
        "kev_listed": True,
        "exploit_available": True,
        "epss_score": 0.97,
        "affected_product": "Apache Log4j2",
        "summary": "JNDI lookup remote code execution (Log4Shell).",
        "confidence": 0.98,
    },
}


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Evaluate CVE exploitability context and calculate remediation urgency."""
    cve_id = str(inputs["cve_id"]).strip().upper()
    if not _CVE_RE.match(cve_id):
        msg = f"Invalid CVE identifier: {inputs['cve_id']!r}"
        raise ValueError(msg)

    opencti_data = inputs.get("opencti_data")
    asset_crit = int(inputs.get("asset_criticality", 70))
    asset_crit = max(0, min(100, asset_crit))

    sources: list[str] = []
    evidence: list[dict[str, Any]] = []

    cvss_score = 0.0
    kev_listed = False
    exploit_available = False
    epss_score: float | None = None
    summary = ""
    confidence = 0.35

    local = _LOCAL_CVE_CATALOG.get(cve_id)
    if local is not None:
        sources.append("local_cve_catalog")
        cvss_score = float(local["cvss_score"])
        kev_listed = bool(local["kev_listed"])
        exploit_available = bool(local["exploit_available"])
        epss_score = float(local["epss_score"])
        summary = str(local["summary"])
        confidence = float(local["confidence"])
        evidence.append(
            {"source": "local_cve_catalog", "digest": _digest({"cve": cve_id, "record": local})}
        )

    if isinstance(opencti_data, dict) and bool(opencti_data.get("found", False)):
        sources.append("opencti")
        raw_ctx = opencti_data.get("cve_context")
        cve_ctx: dict[str, Any] = raw_ctx if isinstance(raw_ctx, dict) else opencti_data
        cvss_score = max(cvss_score, float(cve_ctx.get("cvss_score", 0.0)))
        kev_listed = kev_listed or bool(cve_ctx.get("kev_listed", False))
        exploit_available = exploit_available or bool(cve_ctx.get("exploit_available", False))
        if cve_ctx.get("epss_score") is not None:
            epss_score = float(cve_ctx["epss_score"])
        ext_desc = str(cve_ctx.get("description_sanitized") or "")
        if ext_desc:
            summary = ext_desc
        confidence = max(confidence, float(opencti_data.get("confidence", 0.85)))
        ev_hash = str(opencti_data.get("evidence_digest") or _digest(opencti_data))
        evidence.append({"source": "opencti", "digest": ev_hash})

    matched = bool(sources)
    severity = _severity_from_cvss(cvss_score) if matched else "unknown"

    if not matched:
        urgency = "unknown"
        evidence.append(
            {"source": "cve_lookup", "digest": _digest({"cve": cve_id, "matched": False})}
        )
    elif kev_listed and (cvss_score >= 8.0 or asset_crit >= 80):
        urgency = "emergency"
    elif kev_listed or (exploit_available and cvss_score >= 7.0):
        urgency = "high"
    elif cvss_score >= 4.0:
        urgency = "medium"
    else:
        urgency = "low"

    recommendations: list[str] = []
    if urgency == "emergency":
        recommendations.append(
            f"Prioritize emergency patching or compensating WAF/firewall controls for {cve_id}."
        )
        recommendations.append(
            "Hunt Wazuh package inventory and Suricata IDS alerts for active exploitation."
        )
    elif urgency == "high":
        recommendations.append(
            f"Schedule expedited remediation for {cve_id} and audit internet-facing exposure."
        )
    elif matched:
        recommendations.append(f"Track {cve_id} within standard patch management SLA.")
    else:
        recommendations.append(
            f"No CVE intelligence record found for {cve_id}; verify against upstream NVD/OpenCTI."
        )

    return {
        "findings": [
            {
                "cve_id": cve_id,
                "matched": matched,
                "cvss_score": round(cvss_score, 1),
                "severity": severity,
                "kev_listed": kev_listed,
                "exploit_available": exploit_available,
                "epss_score": epss_score,
                "remediation_urgency": urgency,
                "asset_criticality": asset_crit,
                "summary": summary or f"No vulnerability details found for {cve_id}.",
                "sources": sources,
            }
        ],
        "evidence": evidence,
        "confidence": round(min(0.99, confidence), 4),
        "recommendations": recommendations,
    }
