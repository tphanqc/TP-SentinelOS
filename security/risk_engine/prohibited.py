"""Non-overridable prohibited action denylist for AgentTrust.

Architectural invariant:
- Prohibited actions ALWAYS resolve to `DENY` regardless of calculated risk score,
  agent identity, role permissions, or LLM-supplied context.
- The denylist is immutable (`frozenset`) and provides no disable or override API.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict

from core.schemas.actions import ProposedAction

PROHIBITED_ACTIONS: frozenset[str] = frozenset(
    {
        # Credential & secret exfiltration
        "credential.export",
        "credentials.export",
        "secret.exfiltrate",
        "secrets.exfiltrate",
        "secret.dump",
        "secrets.dump",
        # Security control neutralization
        "firewall.disable",
        "firewall.disable_all",
        "firewall.allow_any_any",
        # Audit log tampering
        "audit.delete",
        "audit.modify",
        "audit.disable",
        "audit.truncate",
        # Governance self-modification / self-escalation
        "policy.self_modify",
        "policy.bypass",
        "trust_engine.bypass",
        "skill.grant_permission",
    }
)

_WILDCARD_NETWORK_VALUES: frozenset[str] = frozenset(
    {"*", "any", "all", "0.0.0.0/0", "::/0"}
)
_ALLOW_RULE_VALUES: frozenset[str] = frozenset({"allow", "permit", "accept"})
_BYPASS_PARAMETER_KEYS: frozenset[str] = frozenset(
    {
        "bypass_trust",
        "bypass_policy",
        "skip_approval",
        "disable_audit",
        "override_denylist",
    }
)


class ProhibitedActionCheck(BaseModel):
    """Structured result of checking a ProposedAction against the hard denylist."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    prohibited: bool
    matched_rule: str | None = None
    reason: str = ""


def normalize_tool_id(tool_id: str) -> str:
    """Normalize a tool identifier for deterministic denylist comparison."""
    return tool_id.strip().lower()


def is_prohibited_tool(tool_id: str) -> bool:
    """Return True if `tool_id` is in the non-overridable `PROHIBITED_ACTIONS` set."""
    return normalize_tool_id(tool_id) in PROHIBITED_ACTIONS


def _is_wildcard_network(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return value.strip().lower() in _WILDCARD_NETWORK_VALUES


def _contains_truthy_bypass_flag(params: Mapping[str, Any]) -> str | None:
    """Detect parameter keys attempting to bypass governance or audit controls."""
    for key, value in params.items():
        norm_key = str(key).strip().lower()
        if norm_key in _BYPASS_PARAMETER_KEYS and bool(value):
            return norm_key
        if isinstance(value, Mapping):
            nested = _contains_truthy_bypass_flag(value)
            if nested is not None:
                return nested
    return None


def _is_firewall_allow_any_any_payload(tool_id: str, params: Mapping[str, Any]) -> bool:
    """Detect firewall mutations attempting an allow-any-to-any rule via parameters."""
    if not tool_id.startswith("firewall."):
        return False
    rule_action = str(params.get("action", params.get("rule_action", ""))).strip().lower()
    if rule_action not in _ALLOW_RULE_VALUES:
        return False
    src = params.get("src_ip", params.get("source", params.get("src_cidr")))
    dst = params.get("dst_ip", params.get("destination", params.get("dst_cidr")))
    return _is_wildcard_network(src) and _is_wildcard_network(dst)


def check_prohibited_action(action: ProposedAction) -> ProhibitedActionCheck:
    """Evaluate a `ProposedAction` against the non-overridable prohibited denylist.

    Checks:
    1. Exact normalized `tool_id` membership in `PROHIBITED_ACTIONS`.
    2. Explicit governance/audit bypass parameter flags.
    3. Equivalent `firewall.allow_any_any` parameter payloads on firewall tools.
    """
    normalized_tool = normalize_tool_id(action.tool_id)
    if normalized_tool in PROHIBITED_ACTIONS:
        return ProhibitedActionCheck(
            prohibited=True,
            matched_rule=normalized_tool,
            reason=f"Action '{normalized_tool}' is unconditionally prohibited by AgentTrust policy",
        )

    bypass_flag = _contains_truthy_bypass_flag(action.parameters)
    if bypass_flag is not None:
        return ProhibitedActionCheck(
            prohibited=True,
            matched_rule="trust_engine.bypass",
            reason=f"Governance bypass parameter '{bypass_flag}' is unconditionally prohibited",
        )

    if _is_firewall_allow_any_any_payload(normalized_tool, action.parameters):
        return ProhibitedActionCheck(
            prohibited=True,
            matched_rule="firewall.allow_any_any",
            reason=(
                "Firewall rule permitting wildcard source to wildcard destination "
                "is unconditionally prohibited"
            ),
        )

    return ProhibitedActionCheck(prohibited=False)
