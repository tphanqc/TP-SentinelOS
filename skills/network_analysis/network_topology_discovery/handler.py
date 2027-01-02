"""Sandboxed Network Topology Discovery skill mapping segments, controls, and pivots."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Synthesize discovered firewalls, network segments, exposure zones, and lateral pivots."""
    env = str(inputs.get("environment") or "lab").strip().lower()
    raw_topos = inputs.get("topologies")
    topos: list[dict[str, Any]] = (
        [t for t in raw_topos if isinstance(t, dict)] if isinstance(raw_topos, list) else []
    )
    raw_conns = inputs.get("connections")
    conns: list[dict[str, Any]] = (
        [c for c in raw_conns if isinstance(c, dict)] if isinstance(raw_conns, list) else []
    )

    firewalls: list[str] = []
    segments: list[dict[str, Any]] = []
    internet_facing_segments: list[str] = []
    dmz_segments: list[str] = []
    unprotected_segments: list[str] = []

    for topo in topos:
        fw_id = str(topo.get("device_id") or topo.get("firewall_id") or "").strip()
        if fw_id and fw_id not in firewalls:
            firewalls.append(fw_id)
        raw_segs = topo.get("segments")
        segs: list[Any] = raw_segs if isinstance(raw_segs, list) else []
        for seg in segs:
            if not isinstance(seg, dict):
                continue
            seg_key = str(seg.get("segment_key") or seg.get("zone") or "unknown")
            cidr = str(seg.get("cidr") or "")
            exposure = str(seg.get("exposure_level") or "internal").lower()
            protected_by = str(seg.get("protected_by") or fw_id)
            segments.append(
                {
                    "segment_key": seg_key,
                    "cidr": cidr,
                    "exposure_level": exposure,
                    "protected_by": protected_by or None,
                }
            )
            if exposure == "internet_facing":
                internet_facing_segments.append(seg_key)
            elif exposure == "dmz":
                dmz_segments.append(seg_key)
            if not protected_by:
                unprotected_segments.append(seg_key)

    # Identify pivot hosts with multi-target internal lateral fan-out
    fanout: dict[str, set[str]] = {}
    for edge in conns:
        src = str(edge.get("src_host") or edge.get("src_ip") or "").strip()
        dst = str(edge.get("dst_host") or edge.get("dst_ip") or "").strip()
        if src and dst and src != dst:
            fanout.setdefault(src, set()).add(dst)
    pivot_hosts = sorted(host for host, targets in fanout.items() if len(targets) >= 2)

    recommendations: list[str] = []
    if unprotected_segments:
        recommendations.append(
            f"Assign explicit firewall protection to uncovered segments: "
            f"{', '.join(unprotected_segments)}."
        )
    if pivot_hosts:
        recommendations.append(
            f"Investigate high lateral fan-out pivot host(s): {', '.join(pivot_hosts)}."
        )
    if not recommendations:
        recommendations.append(
            f"Discovered {len(segments)} protected segment(s) across {len(firewalls)} firewall(s)."
        )

    finding = {
        "environment": env,
        "firewall_count": len(firewalls),
        "firewalls": sorted(firewalls),
        "segment_count": len(segments),
        "segments": segments,
        "internet_facing_segments": sorted(internet_facing_segments),
        "dmz_segments": sorted(dmz_segments),
        "unprotected_segments": sorted(unprotected_segments),
        "lateral_pivot_hosts": pivot_hosts,
    }
    return {
        "findings": [finding],
        "evidence": [{"source": "network_topology_discovery", "digest": _digest(finding)}],
        "confidence": 0.90 if topos else 0.50,
        "recommendations": recommendations,
    }
