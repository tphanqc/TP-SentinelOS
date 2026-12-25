"""Deterministic 5-dimension risk factor calculators (0.0-100.0 per dimension).

Dimensions:
- I (Impact): Action mode, reversibility, action class, and SLA disruption risk.
- B (Blast Radius): Scope breadth, estimated affected assets, dependent assets, wildcards.
- S (Sensitivity): AssetInventory criticality + data classification (conservative fail-safe).
- U (Uncertainty): Inverse verified evidence confidence + independent corroboration penalty.
- C (Contextual Risk): Strictest environment (claimed vs. AssetInventory), active incident
  severity, and recent policy violation attempts.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.actions import ActionEnvironment, BlastRadiusScope, ProposedAction, SlaImpactRisk
from core.schemas.events import EventSeverity
from core.schemas.evidence import DataClassification
from core.storage.asset_inventory import (
    DEFAULT_UNKNOWN_ASSET_CRITICALITY,
    AssetInventory,
    AssetRecord,
)

IMPACT_READ_ONLY_BASE = 5.0
IMPACT_IRREVERSIBLE_BASE = 95.0
IMPACT_DEFAULT_WRITE_BASE = 65.0

_DESTRUCTIVE_TOKENS: tuple[str, ...] = (
    "delete",
    "destroy",
    "wipe",
    "purge",
    "format",
    "terminate",
    "drop",
)
_ISOLATION_TOKENS: tuple[str, ...] = ("isolate", "quarantine", "shutdown", "reboot")
_SUSPENSION_TOKENS: tuple[str, ...] = ("suspend", "disable", "revoke", "lock")
_REVERSIBLE_CONTAINMENT_TOKENS: tuple[str, ...] = (
    "firewall",
    "block",
    "rule",
    "remediate",
    "patch",
    "update",
    "apply",
    "throttle",
)

_SLA_IMPACT_WRITE_BONUS: dict[SlaImpactRisk, float] = {
    "low": 0.0,
    "medium": 8.0,
    "high": 18.0,
    "critical": 25.0,
}
_SLA_IMPACT_READ_BONUS: dict[SlaImpactRisk, float] = {
    "low": 0.0,
    "medium": 5.0,
    "high": 10.0,
    "critical": 15.0,
}

_SCOPE_BASE_SCORES: dict[BlastRadiusScope, float] = {
    "single_ip": 10.0,
    "single_user": 15.0,
    "single_host": 20.0,
    "service": 45.0,
    "subnet": 65.0,
    "global": 95.0,
}

_DATA_CLASSIFICATION_SCORES: dict[DataClassification, float] = {
    "public": 10.0,
    "internal": 40.0,
    "confidential": 75.0,
    "restricted": 100.0,
}

_ENVIRONMENT_RISK_SCORES: dict[ActionEnvironment, float] = {
    "dev": 10.0,
    "lab": 20.0,
    "staging": 50.0,
    "prod": 90.0,
}

_SEVERITY_CONTEXT_BONUS: dict[EventSeverity, float] = {
    "info": 0.0,
    "low": 0.0,
    "medium": 5.0,
    "high": 10.0,
    "critical": 15.0,
}

_WILDCARD_PARAM_VALUES: frozenset[str] = frozenset({"*", "any", "all", "0.0.0.0/0", "::/0"})


class DimensionScore(BaseModel):
    """Deterministic sub-score (0.0-100.0) with human-auditable contributing factors."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    score: float = Field(ge=0.0, le=100.0)
    factors: tuple[str, ...] = ()


class RiskScoringContext(BaseModel):
    """Structured telemetry context supplied to the deterministic RiskEngine.

    Carries only factual telemetry (evidence confidence, corroboration count,
    dependent assets, active incident severity, policy violations, data classification)
    — never LLM-chosen risk scores or authorization overrides.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    verified_evidence_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    corroboration_count: int = Field(default=0, ge=0)
    dependent_asset_count: int = Field(default=0, ge=0)
    incident_severity: EventSeverity = "medium"
    recent_policy_violations: int = Field(default=0, ge=0)
    data_classification: DataClassification | None = None


def clamp_score(value: float) -> float:
    """Clamp a raw numeric score strictly into [0.0, 100.0] and round to 4 decimals."""
    bounded = max(0.0, min(100.0, float(value)))
    return round(bounded, 4)


def resolve_target_asset(
    target_resource: str,
    asset_inventory: AssetInventory | None,
) -> AssetRecord | None:
    """Resolve the highest-criticality matching `AssetRecord` from `AssetInventory`."""
    if asset_inventory is None:
        return None

    direct = asset_inventory.get(target_resource)
    if direct is not None:
        return direct

    candidate = target_resource.split(":", 1)[1] if ":" in target_resource else target_resource
    direct_stripped = asset_inventory.get(candidate)
    if direct_stripped is not None:
        return direct_stripped

    by_host = asset_inventory.find_by_hostname(candidate)
    if by_host is not None:
        return by_host

    try:
        ip_matches = asset_inventory.find_by_ip(candidate)
    except ValueError:
        ip_matches = []
    if ip_matches:
        return max(ip_matches, key=lambda item: item.criticality_score)

    return None


def _contains_wildcard_parameter(params: Mapping[str, Any]) -> bool:
    for value in params.values():
        if isinstance(value, str) and value.strip().lower() in _WILDCARD_PARAM_VALUES:
            return True
        if isinstance(value, Mapping) and _contains_wildcard_parameter(value):
            return True
    return False


def compute_impact_score(action: ProposedAction) -> DimensionScore:
    """Compute Impact (I) in [0, 100] from action mode, reversibility, class, and SLA risk."""
    factors: list[str] = []
    if action.mode == "read_only":
        sla_bonus = _SLA_IMPACT_READ_BONUS[action.blast_radius.sla_impact_risk]
        factors.append(f"mode=read_only(base={IMPACT_READ_ONLY_BASE:.0f})")
        if sla_bonus > 0:
            factors.append(f"sla_impact={action.blast_radius.sla_impact_risk}(+{sla_bonus:.0f})")
        return DimensionScore(
            score=clamp_score(IMPACT_READ_ONLY_BASE + sla_bonus),
            factors=tuple(factors),
        )

    tool_lower = action.tool_id.strip().lower()
    if not action.blast_radius.reversible:
        base = IMPACT_IRREVERSIBLE_BASE
        factors.append(f"irreversible_write(base={base:.0f})")
    elif any(token in tool_lower for token in _DESTRUCTIVE_TOKENS):
        base = IMPACT_IRREVERSIBLE_BASE
        factors.append(f"destructive_action(base={base:.0f})")
    elif any(token in tool_lower for token in _ISOLATION_TOKENS):
        base = 75.0
        factors.append("isolation_action(base=75)")
    elif any(token in tool_lower for token in _SUSPENSION_TOKENS):
        base = 70.0
        factors.append("account_or_service_suspension(base=70)")
    elif any(token in tool_lower for token in _REVERSIBLE_CONTAINMENT_TOKENS):
        base = 55.0
        factors.append("reversible_containment_write(base=55)")
    else:
        base = IMPACT_DEFAULT_WRITE_BASE
        factors.append(f"privileged_write_default(base={base:.0f})")

    sla_bonus = _SLA_IMPACT_WRITE_BONUS[action.blast_radius.sla_impact_risk]
    if sla_bonus > 0:
        factors.append(f"sla_impact={action.blast_radius.sla_impact_risk}(+{sla_bonus:.0f})")

    return DimensionScore(score=clamp_score(base + sla_bonus), factors=tuple(factors))


def compute_blast_radius_score(
    action: ProposedAction,
    context: RiskScoringContext,
) -> DimensionScore:
    """Compute Blast Radius (B) in [0, 100] from scope, asset count, dependencies, and wildcards."""
    factors: list[str] = []
    base = _SCOPE_BASE_SCORES[action.blast_radius.scope_type]
    factors.append(f"scope={action.blast_radius.scope_type}(base={base:.0f})")

    extra_assets = max(0, action.blast_radius.estimated_affected_assets - 1)
    asset_penalty = min(25.0, extra_assets * 3.0)
    if asset_penalty > 0:
        factors.append(
            f"affected_assets={action.blast_radius.estimated_affected_assets}(+{asset_penalty:.0f})"
        )

    dep_penalty = min(20.0, context.dependent_asset_count * 4.0)
    if dep_penalty > 0:
        factors.append(
            f"dependent_assets={context.dependent_asset_count}(+{dep_penalty:.0f})"
        )

    score = base + asset_penalty + dep_penalty
    if _contains_wildcard_parameter(action.parameters):
        score = max(score, 90.0)
        factors.append("wildcard_target_parameter(floor=90)")

    return DimensionScore(score=clamp_score(score), factors=tuple(factors))


def compute_sensitivity_score(
    action: ProposedAction,
    context: RiskScoringContext,
    asset_inventory: AssetInventory | None = None,
) -> DimensionScore:
    """Compute Sensitivity (S) in [0, 100] from AssetInventory criticality & data classification."""
    factors: list[str] = []
    asset = resolve_target_asset(action.target_resource, asset_inventory)

    if asset is not None:
        asset_criticality = float(asset.criticality_score)
        asset_class = asset.data_classification
        factors.append(f"asset_inventory={asset.asset_id}(criticality={asset_criticality:.0f})")
    else:
        asset_criticality = float(DEFAULT_UNKNOWN_ASSET_CRITICALITY)
        asset_class = "confidential"
        factors.append(
            f"uninventoried_asset(conservative_criticality={asset_criticality:.0f})"
        )

    asset_class_score = _DATA_CLASSIFICATION_SCORES[asset_class]
    effective_class = asset_class
    effective_class_score = asset_class_score

    if context.data_classification is not None:
        ctx_score = _DATA_CLASSIFICATION_SCORES[context.data_classification]
        if ctx_score > effective_class_score:
            effective_class = context.data_classification
            effective_class_score = ctx_score
        elif asset is None:
            # For uninventoried assets, still prevent downgrading below internal
            # when an explicit classification is known, while keeping unknown criticality high.
            effective_class = context.data_classification
            effective_class_score = ctx_score

    factors.append(f"data_classification={effective_class}({effective_class_score:.0f})")

    combined = 0.60 * asset_criticality + 0.40 * effective_class_score
    if effective_class == "restricted":
        combined = max(combined, 90.0)
        factors.append("restricted_data_floor(90)")

    return DimensionScore(score=clamp_score(combined), factors=tuple(factors))


def compute_uncertainty_score(context: RiskScoringContext) -> DimensionScore:
    """Compute Uncertainty (U) in [0, 100] from evidence confidence and corroboration count."""
    factors: list[str] = []
    base = 100.0 * (1.0 - context.verified_evidence_confidence)
    factors.append(
        f"evidence_confidence={context.verified_evidence_confidence:.2f}(base={base:.1f})"
    )

    if context.corroboration_count == 0:
        penalty = 20.0
        factors.append("corroboration_count=0(+20)")
    elif context.corroboration_count == 1:
        penalty = 10.0
        factors.append("corroboration_count=1(+10)")
    else:
        penalty = 0.0
        factors.append(f"corroboration_count={context.corroboration_count}(+0)")

    return DimensionScore(score=clamp_score(base + penalty), factors=tuple(factors))


def compute_contextual_risk_score(
    action: ProposedAction,
    context: RiskScoringContext,
    asset_inventory: AssetInventory | None = None,
) -> DimensionScore:
    """Compute Contextual Risk (C) in [0, 100] from environment, severity, and violations.

    Anti-spoofing invariant: if `AssetInventory` maps the target resource to a higher-risk
    environment than `action.environment` (e.g., prod asset labeled as lab), the stricter
    environment score always wins.
    """
    factors: list[str] = []
    claimed_env_score = _ENVIRONMENT_RISK_SCORES[action.environment]
    effective_env = action.environment
    effective_env_score = claimed_env_score

    asset = resolve_target_asset(action.target_resource, asset_inventory)
    if asset is not None:
        asset_env_score = _ENVIRONMENT_RISK_SCORES[asset.environment]
        if asset_env_score > effective_env_score:
            effective_env = asset.environment
            effective_env_score = asset_env_score
            factors.append(
                f"environment_override_from_inventory={effective_env}({effective_env_score:.0f})"
            )
        else:
            factors.append(f"environment={effective_env}({effective_env_score:.0f})")
    else:
        factors.append(f"environment={effective_env}({effective_env_score:.0f})")

    severity_bonus = _SEVERITY_CONTEXT_BONUS[context.incident_severity]
    if severity_bonus > 0:
        factors.append(f"incident_severity={context.incident_severity}(+{severity_bonus:.0f})")

    violation_penalty = context.recent_policy_violations * 15.0
    if violation_penalty > 0:
        factors.append(
            f"recent_policy_violations={context.recent_policy_violations}(+{violation_penalty:.0f})"
        )

    score = effective_env_score + severity_bonus + violation_penalty
    return DimensionScore(score=clamp_score(score), factors=tuple(factors))
