"""Sandboxed Network Flow Analysis skill detecting C2 beaconing and data exfiltration."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from typing import Any

_DEFAULT_LAB_FLOWS: dict[tuple[str, str], list[dict[str, Any]]] = {
    ("10.10.20.15", "198.51.100.77"): [
        {"ts": 1735689600.0, "resp_p": 443, "orig_bytes": 420, "resp_bytes": 280, "proto": "tcp"},
        {"ts": 1735689660.0, "resp_p": 443, "orig_bytes": 430, "resp_bytes": 270, "proto": "tcp"},
        {"ts": 1735689721.0, "resp_p": 443, "orig_bytes": 415, "resp_bytes": 290, "proto": "tcp"},
        {"ts": 1735689780.0, "resp_p": 443, "orig_bytes": 425, "resp_bytes": 280, "proto": "tcp"},
        {"ts": 1735689840.0, "resp_p": 443, "orig_bytes": 418, "resp_bytes": 275, "proto": "tcp"},
    ]
}


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _extract_ts(rec: dict[str, Any], fallback_idx: int) -> float:
    raw = rec.get("ts")
    if isinstance(raw, (int, float)):
        return float(raw)
    return float(fallback_idx * 60)


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Analyze Zeek/Suricata flows between `source_ip` and `destination_ip` over `time_range`."""
    src_ip = str(ipaddress.ip_address(str(inputs["source_ip"]).strip()))
    dst_ip = str(ipaddress.ip_address(str(inputs["destination_ip"]).strip()))
    time_range = str(inputs["time_range"]).strip()
    if not time_range:
        msg = "time_range must not be blank"
        raise ValueError(msg)

    raw_flows = inputs.get("flows")
    flows: list[dict[str, Any]]
    if isinstance(raw_flows, list):
        flows = [
            f
            for f in raw_flows
            if isinstance(f, dict)
            and (
                str(f.get("orig_h", f.get("src_ip", src_ip))) == src_ip
                and str(f.get("resp_h", f.get("dest_ip", dst_ip))) == dst_ip
            )
        ]
    else:
        flows = list(_DEFAULT_LAB_FLOWS.get((src_ip, dst_ip), []))

    conn_count = len(flows)
    total_orig = sum(max(0, int(f.get("orig_bytes", f.get("bytes_toserver", 0)))) for f in flows)
    total_resp = sum(max(0, int(f.get("resp_bytes", f.get("bytes_toclient", 0)))) for f in flows)
    total_bytes = total_orig + total_resp
    upload_ratio = round(total_orig / total_bytes, 4) if total_bytes > 0 else 0.0

    # Compute beaconing periodicity from sorted timestamps
    timestamps = sorted(_extract_ts(f, idx) for idx, f in enumerate(flows))
    mean_interval = 0.0
    jitter_ratio = 1.0
    periodicity_score = 0.0
    is_beaconing = False
    if len(timestamps) >= 4:
        intervals = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
        mean_interval = sum(intervals) / len(intervals)
        if mean_interval > 0.0:
            variance = sum((iv - mean_interval) ** 2 for iv in intervals) / len(intervals)
            jitter_ratio = math.sqrt(variance) / mean_interval
            periodicity_score = max(0.0, min(1.0, 1.0 - jitter_ratio))
            is_beaconing = 1.0 <= mean_interval <= 3600.0 and jitter_ratio <= 0.20

    is_exfil = total_orig >= 1_000_000 and upload_ratio >= 0.80
    ports = sorted(
        {
            int(f.get("resp_p", f.get("dest_port", 0)))
            for f in flows
            if int(f.get("resp_p", f.get("dest_port", 0))) > 0
        }
    )

    signals: list[str] = []
    if is_beaconing:
        signals.append("periodic_c2_beaconing")
    if is_exfil:
        signals.append("asymmetric_outbound_exfiltration")

    if is_beaconing or is_exfil:
        verdict = "malicious"
        confidence = 0.90 if (is_beaconing and is_exfil) else 0.86
    elif conn_count > 0:
        verdict = "benign"
        confidence = 0.72
    else:
        verdict = "no_traffic"
        confidence = 0.45

    recommendations: list[str] = []
    if is_beaconing:
        recommendations.append(
            f"Correlate periodic callbacks ({mean_interval:.1f}s) from {src_ip} to {dst_ip} "
            "with endpoint process telemetry and stage egress block proposal."
        )
    if is_exfil:
        recommendations.append(
            f"Investigate high-volume upload ({total_orig} bytes, ratio={upload_ratio:.2f}) "
            f"from {src_ip} to {dst_ip} for potential data exfiltration."
        )
    if not recommendations:
        recommendations.append(
            f"No anomalous beaconing or exfiltration detected between {src_ip} and {dst_ip}."
        )

    finding = {
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "time_range": time_range,
        "connection_count": conn_count,
        "destination_ports": ports,
        "total_orig_bytes": total_orig,
        "total_resp_bytes": total_resp,
        "upload_ratio": upload_ratio,
        "mean_interval_seconds": round(mean_interval, 2),
        "jitter_ratio": round(jitter_ratio, 4),
        "periodicity_score": round(periodicity_score, 4),
        "is_beaconing": is_beaconing,
        "is_exfiltration": is_exfil,
        "verdict": verdict,
        "signals": signals,
    }
    return {
        "findings": [finding],
        "evidence": [{"source": "network_flow_analysis", "digest": _digest(finding)}],
        "confidence": confidence,
        "recommendations": recommendations,
    }
