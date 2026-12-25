"""Deterministic 5-dimension risk scoring calculator for AgentTrust.

Formula:
    R = 0.30 * I + 0.25 * B + 0.20 * S + 0.15 * U + 0.10 * C

Policy bands:
    0 - 19   -> ALLOW
    20 - 39  -> ALLOW_ENHANCED_LOG
    40 - 59  -> REQUIRE_VALIDATION
    60 - 79  -> REQUIRE_HUMAN_APPROVAL
    80 - 100 -> DENY

Prohibited actions ALWAYS resolve to DENY regardless of composite score R.
"""

from __future__ import annotations

import math
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.actions import ProposedAction, TrustDecisionOutcome
from core.storage.asset_inventory import AssetInventory
from security.risk_engine.dimensions import (
    DimensionScore,
    RiskScoringContext,
    clamp_score,
    compute_blast_radius_score,
    compute_contextual_risk_score,
    compute_impact_score,
    compute_sensitivity_score,
    compute_uncertainty_score,
)
from security.risk_engine.prohibited import check_prohibited_action

WEIGHT_IMPACT: float = 0.30
WEIGHT_BLAST_RADIUS: float = 0.25
WEIGHT_SENSITIVITY: float = 0.20
WEIGHT_UNCERTAINTY: float = 0.15
WEIGHT_CONTEXTUAL: float = 0.10

FORMULA_VERSION: str = "sentinel-risk-v1"


class RiskBand(StrEnum):
    """Canonical AgentTrust policy bands mapped from composite risk score R."""

    ALLOW = "ALLOW"
    ALLOW_ENHANCED_LOG = "ALLOW_ENHANCED_LOG"
    REQUIRE_VALIDATION = "REQUIRE_VALIDATION"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    DENY = "DENY"

    def to_trust_outcome(self) -> TrustDecisionOutcome:
        """Map this risk band to the canonical `TrustDecisionOutcome` literal."""
        mapping: dict[RiskBand, TrustDecisionOutcome] = {
            RiskBand.ALLOW: "allow",
            RiskBand.ALLOW_ENHANCED_LOG: "allow_enhanced_log",
            RiskBand.REQUIRE_VALIDATION: "require_validation",
            RiskBand.REQUIRE_HUMAN_APPROVAL: "require_approval",
            RiskBand.DENY: "deny",
        }
        return mapping[self]

    def severity_rank(self) -> int:
        """Return monotonic strictness rank (0 = ALLOW .. 4 = DENY)."""
        ranks: dict[RiskBand, int] = {
            RiskBand.ALLOW: 0,
            RiskBand.ALLOW_ENHANCED_LOG: 1,
            RiskBand.REQUIRE_VALIDATION: 2,
            RiskBand.REQUIRE_HUMAN_APPROVAL: 3,
            RiskBand.DENY: 4,
        }
        return ranks[self]


def _validate_dimension_value(name: str, value: float) -> float:
    if math.isnan(value) or math.isinf(value) or value < 0.0 or value > 100.0:
        msg = f"Risk dimension '{name}' must be a finite number in [0.0, 100.0], got {value!r}"
        raise ValueError(msg)
    return float(value)


def compute_composite_risk(
    *,
    impact: float,
    blast_radius: float,
    sensitivity: float,
    uncertainty: float,
    contextual_risk: float,
) -> float:
    """Compute exact weighted risk score R = 0.30I + 0.25B + 0.20S + 0.15U + 0.10C."""
    i_val = _validate_dimension_value("impact", impact)
    b_val = _validate_dimension_value("blast_radius", blast_radius)
    s_val = _validate_dimension_value("sensitivity", sensitivity)
    u_val = _validate_dimension_value("uncertainty", uncertainty)
    c_val = _validate_dimension_value("contextual_risk", contextual_risk)

    raw = (
        WEIGHT_IMPACT * i_val
        + WEIGHT_BLAST_RADIUS * b_val
        + WEIGHT_SENSITIVITY * s_val
        + WEIGHT_UNCERTAINTY * u_val
        + WEIGHT_CONTEXTUAL * c_val
    )
    return clamp_score(raw)


def classify_risk_band(score: float) -> RiskBand:
    """Map composite score R in [0.0, 100.0] to the exact AgentTrust policy band."""
    validated = _validate_dimension_value("composite_score", score)
    if validated < 20.0:
        return RiskBand.ALLOW
    if validated < 40.0:
        return RiskBand.ALLOW_ENHANCED_LOG
    if validated < 60.0:
        return RiskBand.REQUIRE_VALIDATION
    if validated < 80.0:
        return RiskBand.REQUIRE_HUMAN_APPROVAL
    return RiskBand.DENY


class RiskAssessment(BaseModel):
    """Immutable deterministic risk scoring result emitted by `RiskEngine`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    impact: DimensionScore
    blast_radius: DimensionScore
    sensitivity: DimensionScore
    uncertainty: DimensionScore
    contextual_risk: DimensionScore
    composite_score: float = Field(ge=0.0, le=100.0)
    band: RiskBand
    decision: TrustDecisionOutcome
    prohibited: bool = False
    prohibited_rule: str | None = None
    reasons: tuple[str, ...] = ()
    formula_version: str = FORMULA_VERSION


class RiskEngine:
    """Deterministic risk evaluation engine bound to `AssetInventory`."""

    def __init__(self, asset_inventory: AssetInventory | None = None) -> None:
        self._asset_inventory = asset_inventory

    @property
    def asset_inventory(self) -> AssetInventory | None:
        """Return the configured `AssetInventory`, if any."""
        return self._asset_inventory

    def evaluate(
        self,
        action: ProposedAction,
        context: RiskScoringContext | None = None,
    ) -> RiskAssessment:
        """Deterministically evaluate a `ProposedAction` and return a `RiskAssessment`.

        Non-overridable invariant:
        - Any action matching `PROHIBITED_ACTIONS` (or prohibited parameter payloads)
          ALWAYS returns `RiskBand.DENY` / `decision="deny"`, regardless of `composite_score`.
        """
        ctx = context or RiskScoringContext()
        prohibited_check = check_prohibited_action(action)

        impact = compute_impact_score(action)
        blast_radius = compute_blast_radius_score(action, ctx)
        sensitivity = compute_sensitivity_score(action, ctx, self._asset_inventory)
        uncertainty = compute_uncertainty_score(ctx)
        contextual_risk = compute_contextual_risk_score(action, ctx, self._asset_inventory)

        composite = compute_composite_risk(
            impact=impact.score,
            blast_radius=blast_radius.score,
            sensitivity=sensitivity.score,
            uncertainty=uncertainty.score,
            contextual_risk=contextual_risk.score,
        )

        reasons: list[str] = []
        if prohibited_check.prohibited:
            band = RiskBand.DENY
            reasons.append(prohibited_check.reason)
        else:
            band = classify_risk_band(composite)

        reasons.append(
            f"R={composite:.2f} "
            f"(I={impact.score:.1f}, B={blast_radius.score:.1f}, "
            f"S={sensitivity.score:.1f}, U={uncertainty.score:.1f}, "
            f"C={contextual_risk.score:.1f}) -> {band.value}"
        )

        return RiskAssessment(
            impact=impact,
            blast_radius=blast_radius,
            sensitivity=sensitivity,
            uncertainty=uncertainty,
            contextual_risk=contextual_risk,
            composite_score=composite,
            band=band,
            decision=band.to_trust_outcome(),
            prohibited=prohibited_check.prohibited,
            prohibited_rule=prohibited_check.matched_rule,
            reasons=tuple(reasons),
        )
