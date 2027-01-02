"""Sandboxed Firewall Inspection skill auditing ACL rules for risk and target coverage."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any

_SENSITIVE_ADMIN_PORTS: frozenset[int] = frozenset({22, 23, 3389, 445, 5985})
_ANY_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0", "any"})


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _ip_in_cidr(ip_str: str, cidr_str: str) -> bool:
    if cidr_str.strip().lower() in _ANY_CIDRS:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        net = ipaddress.ip_network(cidr_str, strict=False)
        return addr.version == net.version and addr in net
    except ValueError:
        return False


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Audit ordered firewall rules for exposure, shadowing, and target IP coverage."""
    fw_id = str(inputs["firewall_id"]).strip()
    if not fw_id:
        msg = "firewall_id must not be blank"
        raise ValueError(msg)

    raw_rules = inputs.get("rules")
    rules: list[dict[str, Any]] = (
        [r for r in raw_rules if isinstance(r, dict)] if isinstance(raw_rules, list) else []
    )
    ordered = sorted(
        rules,
        key=lambda r: (int(r.get("priority", 65535)), str(r.get("rule_id", ""))),
    )

    target_ip_raw = inputs.get("target_ip")
    target_ip = str(ipaddress.ip_address(str(target_ip_raw).strip())) if target_ip_raw else None
    target_port = int(inputs["target_port"]) if inputs.get("target_port") is not None else None

    overly_permissive: list[str] = []
    exposed_admin_rules: list[str] = []
    shadowed_rules: list[str] = []
    seen_broad_blocks: set[tuple[str, str, int | None]] = set()

    target_verdict = "not_evaluated"
    target_matched_rule: str | None = None

    for rule in ordered:
        if not bool(rule.get("enabled", True)):
            continue
        rid = str(rule.get("rule_id") or "unnamed")
        action = str(rule.get("action") or "deny").lower()
        src_cidr = str(rule.get("src_cidr") or "0.0.0.0/0").lower()
        dst_cidr = str(rule.get("dst_cidr") or "0.0.0.0/0").lower()
        dst_port = int(rule["dst_port"]) if rule.get("dst_port") is not None else None
        proto = str(rule.get("proto") or "any").lower()

        if (
            action == "allow"
            and src_cidr in _ANY_CIDRS
            and dst_cidr in _ANY_CIDRS
            and dst_port is None
        ):
            overly_permissive.append(rid)

        if action == "allow" and src_cidr in _ANY_CIDRS and dst_port in _SENSITIVE_ADMIN_PORTS:
            exposed_admin_rules.append(rid)

        sig = (src_cidr, dst_cidr, dst_port)
        if sig in seen_broad_blocks:
            shadowed_rules.append(rid)
        elif action in {"deny", "drop", "reject"} and proto == "any":
            seen_broad_blocks.add(sig)

        if target_ip is not None and target_matched_rule is None:
            dst_match = _ip_in_cidr(target_ip, dst_cidr)
            port_match = dst_port is None or target_port is None or dst_port == target_port
            if dst_match and port_match:
                target_matched_rule = rid
                target_verdict = "allowed" if action == "allow" else "blocked"

    if target_ip is not None and target_matched_rule is None:
        target_verdict = "blocked_default_deny"

    issues_found = len(overly_permissive) + len(exposed_admin_rules) + len(shadowed_rules)
    risk_posture = (
        "critical"
        if overly_permissive
        else ("high" if exposed_admin_rules else ("medium" if shadowed_rules else "healthy"))
    )

    recommendations: list[str] = []
    if overly_permissive:
        recommendations.append(
            f"Replace overly permissive allow-any rules on {fw_id}: {', '.join(overly_permissive)}."
        )
    if exposed_admin_rules:
        recommendations.append(
            f"Restrict internet-exposed admin port rules: {', '.join(exposed_admin_rules)}."
        )
    if shadowed_rules:
        recommendations.append(
            f"Review shadowed unreachable ACL rules on {fw_id}: {', '.join(shadowed_rules)}."
        )
    if target_ip is not None and target_verdict == "allowed":
        recommendations.append(
            f"Target {target_ip} is currently ALLOWED by rule '{target_matched_rule}'; "
            "stage a higher-priority block proposal if malicious."
        )
    if not recommendations:
        recommendations.append(f"Firewall {fw_id} ACL posture appears well-scoped.")

    finding = {
        "firewall_id": fw_id,
        "total_rules_inspected": len(ordered),
        "risk_posture": risk_posture,
        "overly_permissive_rules": overly_permissive,
        "exposed_admin_port_rules": exposed_admin_rules,
        "shadowed_rules": shadowed_rules,
        "target_ip": target_ip,
        "target_port": target_port,
        "target_verdict": target_verdict,
        "target_matched_rule": target_matched_rule,
        "issue_count": issues_found,
    }
    return {
        "findings": [finding],
        "evidence": [{"source": "firewall_inspection", "digest": _digest(finding)}],
        "confidence": 0.92 if ordered else 0.60,
        "recommendations": recommendations,
    }
