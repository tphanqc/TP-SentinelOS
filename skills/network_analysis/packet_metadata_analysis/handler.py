"""Sandboxed Packet Metadata Analysis skill correlating Suricata EVE, TLS SNI, and JA3."""

from __future__ import annotations

import hashlib
import json
from typing import Any

_KNOWN_MALICIOUS_JA3: dict[str, str] = {
    "72a589da586844d7f0818ce684948eea": "Cobalt Strike Beacon Default TLS",
    "a0e9f5d64349fb13191bc781f81f42e1": "Metasploit Meterpreter HTTPS",
    "e7d705a3286e19ea42f587b344ee6865": "Tor Client Default Fingerprint",
}


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _extract_ja3(rec: dict[str, Any]) -> str | None:
    if isinstance(rec.get("ja3"), str) and rec["ja3"].strip():
        return str(rec["ja3"]).strip().lower()
    tls = rec.get("tls")
    if isinstance(tls, dict):
        ja3_obj = tls.get("ja3")
        if isinstance(ja3_obj, dict) and isinstance(ja3_obj.get("hash"), str):
            return str(ja3_obj["hash"]).strip().lower()
        if isinstance(tls.get("ja3_hash"), str):
            return str(tls["ja3_hash"]).strip().lower()
    return None


def _extract_sni(rec: dict[str, Any]) -> str | None:
    if isinstance(rec.get("server_name"), str) and rec["server_name"].strip():
        return str(rec["server_name"]).strip().lower()
    tls = rec.get("tls")
    if isinstance(tls, dict) and isinstance(tls.get("sni"), str) and tls["sni"].strip():
        return str(tls["sni"]).strip().lower()
    return None


def run(inputs: dict[str, Any]) -> dict[str, Any]:
    """Correlate Suricata EVE & TLS metadata for malicious JA3, IDS alerts, and port anomalies."""
    src_filter = str(inputs["source_ip"]).strip() if inputs.get("source_ip") else None
    dst_filter = str(inputs["destination_ip"]).strip() if inputs.get("destination_ip") else None

    raw_recs = inputs.get("eve_records")
    records: list[dict[str, Any]] = (
        [r for r in raw_recs if isinstance(r, dict)] if isinstance(raw_recs, list) else []
    )

    matched_ja3: list[dict[str, str]] = []
    high_sev_signatures: list[str] = []
    observed_snis: set[str] = set()
    non_standard_tls_ports: set[int] = set()
    analyzed = 0

    for rec in records:
        src = str(rec.get("src_ip") or rec.get("orig_h") or "").strip()
        dst = str(rec.get("dest_ip") or rec.get("resp_h") or "").strip()
        if src_filter and src != src_filter:
            continue
        if dst_filter and dst != dst_filter:
            continue
        analyzed += 1

        ja3 = _extract_ja3(rec)
        if ja3 and ja3 in _KNOWN_MALICIOUS_JA3:
            entry = {"ja3": ja3, "family": _KNOWN_MALICIOUS_JA3[ja3]}
            if entry not in matched_ja3:
                matched_ja3.append(entry)

        sni = _extract_sni(rec)
        if sni:
            observed_snis.add(sni)
            dport = int(rec.get("dest_port", rec.get("resp_p", 443)) or 443)
            if dport not in {443, 8443, 993, 995, 465, 636}:
                non_standard_tls_ports.add(dport)

        alert = rec.get("alert")
        if isinstance(alert, dict):
            sev = int(alert.get("severity", 3) or 3)
            sig = str(alert.get("signature") or "").strip()
            if sev <= 1 and sig and sig not in high_sev_signatures:
                high_sev_signatures.append(sig)

    signals: list[str] = []
    if matched_ja3:
        signals.append("malicious_ja3_fingerprint")
    if high_sev_signatures:
        signals.append("high_severity_ids_alert")
    if non_standard_tls_ports:
        signals.append("tls_on_non_standard_port")

    verdict = "malicious" if (matched_ja3 or high_sev_signatures) else (
        "suspicious" if non_standard_tls_ports else "benign"
    )
    confidence = 0.93 if (matched_ja3 and high_sev_signatures) else (
        0.86 if verdict == "malicious" else 0.70
    )

    recommendations: list[str] = []
    if matched_ja3:
        families = ", ".join(m["family"] for m in matched_ja3)
        recommendations.append(
            f"Matched malicious TLS JA3 fingerprint ({families}); block C2 destination and "
            "investigate originating host process."
        )
    if high_sev_signatures:
        recommendations.append(
            "Correlate high-severity Suricata alerts with Zeek flows and Wazuh host telemetry."
        )
    if not recommendations:
        recommendations.append("No malicious JA3 or high-severity IDS signatures matched.")

    finding = {
        "records_analyzed": analyzed,
        "matched_ja3": matched_ja3,
        "high_severity_signatures": high_sev_signatures,
        "observed_snis": sorted(observed_snis),
        "non_standard_tls_ports": sorted(non_standard_tls_ports),
        "signals": signals,
        "verdict": verdict,
    }
    return {
        "findings": [finding],
        "evidence": [{"source": "packet_metadata_analysis", "digest": _digest(finding)}],
        "confidence": confidence,
        "recommendations": recommendations,
    }
