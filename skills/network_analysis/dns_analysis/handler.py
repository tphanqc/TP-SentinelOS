"""Sandboxed DNS Analysis skill detecting DGA NXDOMAIN bursts, tunneling, and fast-flux."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from collections import Counter
from typing import Any


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Analyze DNS telemetry logs for tunneling, DGA NXDOMAIN bursts, and fast-flux chains."""
    src_filter = str(inputs["source_ip"]).strip() if inputs.get("source_ip") else None
    dom_filter = str(inputs["domain"]).strip().lower().rstrip(".") if inputs.get("domain") else None

    raw_logs = inputs.get("dns_logs")
    logs: list[dict[str, Any]] = (
        [rec for rec in raw_logs if isinstance(rec, dict)] if isinstance(raw_logs, list) else []
    )

    filtered: list[dict[str, Any]] = []
    for rec in logs:
        orig = str(rec.get("orig_h") or rec.get("src_ip") or "").strip()
        query = str(rec.get("query") or rec.get("rrname") or "").strip().lower().rstrip(".")
        if not query:
            continue
        if src_filter and orig != src_filter:
            continue
        if dom_filter and query != dom_filter and not query.endswith(f".{dom_filter}"):
            continue
        filtered.append(rec)

    nxdomain_count = 0
    tunneling_queries: list[str] = []
    fast_flux_domains: list[str] = []
    resolved_ips: set[str] = set()
    cname_targets: set[str] = set()
    unique_queries: set[str] = set()

    for rec in filtered:
        query = str(rec.get("query") or rec.get("rrname") or "").strip().lower().rstrip(".")
        unique_queries.add(query)
        rcode = str(rec.get("rcode_name") or rec.get("rcode") or "NOERROR").upper()
        if rcode == "NXDOMAIN":
            nxdomain_count += 1

        labels = query.split(".")
        left_label = labels[0] if labels else ""
        if len(left_label) >= 30 and _shannon_entropy(left_label) >= 3.6:
            if query not in tunneling_queries:
                tunneling_queries.append(query)

        raw_answers = rec.get("answers")
        answers: list[Any] = raw_answers if isinstance(raw_answers, list) else []
        ip_answers = [str(a).strip() for a in answers if isinstance(a, str) and _is_ip(a)]
        for ip_val in ip_answers:
            resolved_ips.add(ip_val)
        for ans in answers:
            if isinstance(ans, str) and not _is_ip(ans):
                cname_targets.add(ans.strip().lower().rstrip("."))

        ttls = rec.get("ttls", rec.get("TTLs"))
        if isinstance(ttls, list) and ttls:
            numeric_ttls = [float(t) for t in ttls if isinstance(t, (int, float))]
            if numeric_ttls and min(numeric_ttls) <= 60.0 and len(ip_answers) >= 3:
                if query not in fast_flux_domains:
                    fast_flux_domains.append(query)

    total = len(filtered)
    nxdomain_ratio = round(nxdomain_count / total, 4) if total > 0 else 0.0
    dga_burst = nxdomain_count >= 5 and nxdomain_ratio >= 0.50

    signals: list[str] = []
    if dga_burst:
        signals.append("dga_nxdomain_burst")
    if tunneling_queries:
        signals.append("dns_tunneling_suspected")
    if fast_flux_domains:
        signals.append("fast_flux_resolution")

    verdict = "malicious" if len(signals) >= 2 or tunneling_queries else (
        "suspicious" if signals else "benign"
    )
    confidence = 0.88 if verdict == "malicious" else (0.78 if verdict == "suspicious" else 0.70)

    recommendations: list[str] = []
    if tunneling_queries:
        recommendations.append(
            "Inspect source host for DNS tunneling tools and restrict unauthorized external DNS."
        )
    if dga_burst:
        recommendations.append(
            "High NXDOMAIN ratio indicates potential DGA malware; isolate host for EDR triage."
        )
    if fast_flux_domains:
        recommendations.append(
            f"Enrich fast-flux domains via Threat Intelligence: {', '.join(fast_flux_domains)}."
        )
    if not recommendations:
        recommendations.append("DNS telemetry within normal resolution bounds.")

    finding = {
        "total_queries_analyzed": total,
        "unique_domains": len(unique_queries),
        "nxdomain_count": nxdomain_count,
        "nxdomain_ratio": nxdomain_ratio,
        "dga_burst_detected": dga_burst,
        "tunneling_queries": tunneling_queries[:20],
        "fast_flux_domains": fast_flux_domains,
        "resolved_ips": sorted(resolved_ips),
        "cname_targets": sorted(cname_targets),
        "signals": signals,
        "verdict": verdict,
    }
    return {
        "findings": [finding],
        "evidence": [{"source": "dns_analysis", "digest": _digest(finding)}],
        "confidence": confidence,
        "recommendations": recommendations,
    }
