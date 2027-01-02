"""Sandboxed Routing Analysis skill auditing Cisco/Juniper routing tables for anomalies."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any

_EXTERNAL_IFACE_HINTS = ("outside", "untrust", "wan", "external", "inet")
_RFC1918_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _is_rfc1918_cidr(cidr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
        if not isinstance(net, ipaddress.IPv4Network):
            return False
        return any(net.subnet_of(priv) for priv in _RFC1918_NETS)
    except ValueError:
        return False


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Audit discovered routing table entries for default-route hijacks and RFC1918 leaks."""
    device_id = str(inputs["device_id"]).strip()
    if not device_id:
        msg = "device_id must not be blank"
        raise ValueError(msg)

    raw_routes = inputs.get("routes")
    routes: list[dict[str, Any]] = (
        [r for r in raw_routes if isinstance(r, dict)] if isinstance(raw_routes, list) else []
    )
    expected_gw = (
        str(ipaddress.ip_address(str(inputs["expected_default_nexthop"]).strip()))
        if inputs.get("expected_default_nexthop")
        else None
    )

    default_routes: list[dict[str, Any]] = []
    unexpected_default_hops: list[str] = []
    rfc1918_external_leaks: list[str] = []
    protocol_counts: dict[str, int] = {}

    for rt in routes:
        dest = str(rt.get("destination_cidr") or "").strip()
        nh = str(rt.get("next_hop") or "").strip() or None
        iface = str(rt.get("interface") or "").strip()
        proto = str(rt.get("protocol") or "unknown").strip().lower()
        protocol_counts[proto] = protocol_counts.get(proto, 0) + 1

        if dest in {"0.0.0.0/0", "::/0"}:
            default_routes.append({"next_hop": nh, "interface": iface, "protocol": proto})
            if expected_gw is not None and nh is not None and nh != expected_gw:
                unexpected_default_hops.append(nh)

        if _is_rfc1918_cidr(dest) and any(h in iface.lower() for h in _EXTERNAL_IFACE_HINTS):
            rfc1918_external_leaks.append(f"{dest} via {iface}")

    anomalies: list[str] = []
    if unexpected_default_hops:
        anomalies.append("unexpected_default_route_nexthop")
    if rfc1918_external_leaks:
        anomalies.append("rfc1918_route_leak_to_external_interface")
    if len(default_routes) > 2:
        anomalies.append("excessive_default_routes")

    verdict = "critical" if unexpected_default_hops else ("suspicious" if anomalies else "healthy")
    confidence = 0.92 if routes else 0.55

    recommendations: list[str] = []
    if unexpected_default_hops:
        recommendations.append(
            f"Verify unauthorized default-route next-hop(s) on {device_id}: "
            f"{', '.join(unexpected_default_hops)} (expected {expected_gw})."
        )
    if rfc1918_external_leaks:
        recommendations.append(
            f"Audit RFC1918 routes pointing to external interfaces: "
            f"{', '.join(rfc1918_external_leaks)}."
        )
    if not recommendations:
        recommendations.append(f"Routing table on {device_id} matches expected baseline.")

    finding = {
        "device_id": device_id,
        "total_routes": len(routes),
        "protocol_counts": protocol_counts,
        "default_routes": default_routes,
        "unexpected_default_nexthops": unexpected_default_hops,
        "rfc1918_external_leaks": rfc1918_external_leaks,
        "anomalies": anomalies,
        "verdict": verdict,
    }
    return {
        "findings": [finding],
        "evidence": [{"source": "routing_analysis", "digest": _digest(finding)}],
        "confidence": confidence,
        "recommendations": recommendations,
    }
