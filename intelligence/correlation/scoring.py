"""Confidence calibration, polarity conflict detection, and entity extraction (Spec 05 §4)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AssessmentPolarity = Literal["malicious", "benign", "neutral"]

SINGLE_SOURCE_DISCOUNT = 0.80
MAX_CALIBRATED_CONFIDENCE = 0.99
CONFLICT_CONFIDENCE_FACTOR = 0.55

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|gov|edu|mil|co|info|biz|ru|cn|xyz|top|example|corp|local)\b",
    re.IGNORECASE,
)
_PREF_HOST_RE = re.compile(r"\b(?:host|device|server):([a-zA-Z0-9._-]+)\b", re.IGNORECASE)
_PREF_USER_RE = re.compile(r"\b(?:user|account|principal):([a-zA-Z0-9._-]+)\b", re.IGNORECASE)
_SVC_USER_RE = re.compile(r"\b(svc_[a-zA-Z0-9_-]+)\b")

_BENIGN_CUES: tuple[str, ...] = (
    "false positive",
    "benign",
    "allowlisted",
    "whitelisted",
    "signed updater",
    "legitimate",
    "authorized scanner",
    "expected maintenance",
    "clean reputation",
    "no malicious",
)
_MALICIOUS_CUES: tuple[str, ...] = (
    "malicious",
    "compromised",
    "c2",
    "command and control",
    "beacon",
    "cobalt strike",
    "exfiltrat",
    "unauthorized",
    "exploit",
    "backdoor",
    "lateral movement",
    "privilege escalation",
    "suspicious",
    "hostile",
    "malware",
    "ransomware",
)


class EvidenceSignal(BaseModel):
    """Single agent/tool observation contributing to a correlated entity assessment."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_agent: str = Field(min_length=1, max_length=128)
    source_role: str = Field(min_length=1, max_length=128)
    source_tool: str = Field(min_length=1, max_length=128)
    raw_confidence: float = Field(ge=0.0, le=1.0)
    polarity: AssessmentPolarity
    evidence_refs: tuple[str, ...] = ()
    statement: str = Field(min_length=1, max_length=2048)


class CorrelatedEntityAssessment(BaseModel):
    """Confidence-calibrated synthesis for one entity across independent specialist sources."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entity_key: str
    entity_type: Literal["ip", "domain", "cve", "device", "user"]
    normalized_value: str
    calibrated_confidence: float = Field(ge=0.0, le=1.0)
    independent_source_count: int = Field(ge=1)
    conflict_detected: bool = False
    polarity_consensus: AssessmentPolarity
    agreeing_sources: tuple[str, ...] = ()
    conflicting_sources: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    signals: tuple[EvidenceSignal, ...] = ()


def classify_polarity(text: str) -> AssessmentPolarity:
    """Deterministically classify finding/fact sentiment as malicious, benign, or neutral."""
    lowered = text.lower()
    has_benign = any(cue in lowered for cue in _BENIGN_CUES)
    has_malicious = any(cue in lowered for cue in _MALICIOUS_CUES)

    if has_benign and not has_malicious:
        return "benign"
    if has_malicious and not has_benign:
        return "malicious"
    if has_benign and has_malicious:
        # Phrases like "no malicious activity; signed updater" indicate benign
        if "no malicious" in lowered or "false positive" in lowered or "allowlisted" in lowered:
            return "benign"
        return "malicious"
    return "neutral"


def calibrate_confidence(
    raw_confidences: Sequence[float],
    *,
    conflict_detected: bool = False,
) -> float:
    """Calibrate multi-source confidence per Spec 05 §4.2.

    - Single independent source (`k == 1`): `raw * 0.80`
    - Multiple corroborating sources (`k >= 2`): noisy-OR `1 - prod(1 - c_i)`, capped at `0.99`
    - Conflict penalty: multiplies result by `CONFLICT_CONFIDENCE_FACTOR` (`0.55`) to raise
      downstream RiskEngine uncertainty `U` when independent sources disagree.
    """
    valid = [max(0.0, min(1.0, float(c))) for c in raw_confidences]
    if not valid:
        return 0.0

    if len(valid) == 1:
        calibrated = valid[0] * SINGLE_SOURCE_DISCOUNT
    else:
        complement_prod = 1.0
        for conf in valid:
            complement_prod *= 1.0 - conf
        calibrated = 1.0 - complement_prod

    calibrated = min(MAX_CALIBRATED_CONFIDENCE, calibrated)
    if conflict_detected:
        calibrated *= CONFLICT_CONFIDENCE_FACTOR

    return round(max(0.0, min(MAX_CALIBRATED_CONFIDENCE, calibrated)), 6)


def extract_entities_from_text(
    text: str,
) -> list[tuple[Literal["ip", "domain", "cve", "device", "user"], str]]:
    """Extract normalized `(entity_type, normalized_value)` pairs from telemetry/finding text."""
    found: list[tuple[Literal["ip", "domain", "cve", "device", "user"], str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(etype: Literal["ip", "domain", "cve", "device", "user"], val: str) -> None:
        key = (etype, val)
        if key not in seen:
            seen.add(key)
            found.append((etype, val))

    for raw_ip in _IPV4_RE.findall(text):
        try:
            canonical_ip = str(ipaddress.ip_address(raw_ip))
            _add("ip", canonical_ip)
        except ValueError:
            continue

    for raw_cve in _CVE_RE.findall(text):
        _add("cve", raw_cve.upper())

    for raw_host in _PREF_HOST_RE.findall(text):
        _add("device", raw_host.strip().lower())

    for raw_user in _PREF_USER_RE.findall(text):
        _add("user", raw_user.strip().lower())

    for svc_user in _SVC_USER_RE.findall(text):
        _add("user", svc_user.strip().lower())

    for raw_domain in _DOMAIN_RE.findall(text):
        norm_dom = raw_domain.strip().lower().rstrip(".")
        # Skip values already matched as IPv4
        try:
            ipaddress.ip_address(norm_dom)
            continue
        except ValueError:
            pass
        _add("domain", norm_dom)

    return found
