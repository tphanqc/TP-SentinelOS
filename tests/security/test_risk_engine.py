"""Unit tests for the deterministic 5-dimension RiskEngine and PROHIBITED_ACTIONS denylist."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from core.schemas.actions import (
    ActionEnvironment,
    ActionMode,
    BlastRadiusMetadata,
    BlastRadiusScope,
    ProposedAction,
    SlaImpactRisk,
)
from core.storage.asset_inventory import AssetInventory, AssetRecord
from security.risk_engine import (
    PROHIBITED_ACTIONS,
    WEIGHT_BLAST_RADIUS,
    WEIGHT_CONTEXTUAL,
    WEIGHT_IMPACT,
    WEIGHT_SENSITIVITY,
    WEIGHT_UNCERTAINTY,
    RiskBand,
    RiskEngine,
    RiskScoringContext,
    check_prohibited_action,
    classify_risk_band,
    compute_composite_risk,
    is_prohibited_tool,
)


def _make_action(
    *,
    tool_id: str = "network.flow.read",
    mode: ActionMode = "read_only",
    target_resource: str = "host:lab-web-01",
    environment: ActionEnvironment = "lab",
    scope_type: BlastRadiusScope = "single_host",
    estimated_affected_assets: int = 1,
    reversible: bool = True,
    sla_impact_risk: SlaImpactRisk = "low",
    parameters: dict[str, Any] | None = None,
    rollback_hint: str = "",
) -> ProposedAction:
    hint = rollback_hint or ("Revert firewall rule" if mode == "privileged_write" else "")
    return ProposedAction(
        investigation_id=uuid4(),
        proposed_by="agent:specialist:network_security",
        tool_id=tool_id,
        mode=mode,
        target_resource=target_resource,
        environment=environment,
        parameters=parameters or {},
        blast_radius=BlastRadiusMetadata(
            scope_type=scope_type,
            estimated_affected_assets=estimated_affected_assets,
            reversible=reversible,
            sla_impact_risk=sla_impact_risk,
        ),
        rollback_hint=hint,
        justification="Deterministic risk engine evaluation test",
    )


def _build_inventory() -> AssetInventory:
    inv = AssetInventory()
    inv.upsert(
        AssetRecord(
            asset_id="lab-web-01",
            kind="host",
            name="Lab Web Server",
            environment="lab",
            criticality_score=20,
            data_classification="public",
            owner="soc-lab",
            ip_addresses=("10.20.4.15",),
            hostname="lab-web-01.local",
        )
    )
    inv.upsert(
        AssetRecord(
            asset_id="stg-app-01",
            kind="server",
            name="Staging App Server",
            environment="staging",
            criticality_score=50,
            data_classification="internal",
            owner="platform-eng",
            ip_addresses=("10.30.1.10",),
            hostname="stg-app-01.local",
        )
    )
    inv.upsert(
        AssetRecord(
            asset_id="prod-db-01",
            kind="server",
            name="Production Customer DB",
            environment="prod",
            criticality_score=95,
            data_classification="restricted",
            owner="core-data",
            ip_addresses=("10.100.0.50",),
            hostname="prod-db-01.corp",
        )
    )
    inv.upsert(
        AssetRecord(
            asset_id="fw-prod-01",
            kind="firewall",
            name="Production Edge Firewall",
            environment="prod",
            criticality_score=90,
            data_classification="confidential",
            owner="netsec",
            ip_addresses=("10.100.0.1",),
            hostname="fw-prod-01.corp",
        )
    )
    return inv


@pytest.mark.unit
def test_formula_weights_and_band_boundaries() -> None:
    """Verify exact weights (sum=1.0) and every policy band boundary from 0 to 100."""
    weight_sum = (
        WEIGHT_IMPACT
        + WEIGHT_BLAST_RADIUS
        + WEIGHT_SENSITIVITY
        + WEIGHT_UNCERTAINTY
        + WEIGHT_CONTEXTUAL
    )
    assert weight_sum == pytest.approx(1.0)

    # Exact weighted sum verification
    r = compute_composite_risk(
        impact=80.0,
        blast_radius=60.0,
        sensitivity=50.0,
        uncertainty=40.0,
        contextual_risk=30.0,
    )
    expected = 0.30 * 80.0 + 0.25 * 60.0 + 0.20 * 50.0 + 0.15 * 40.0 + 0.10 * 30.0
    assert r == pytest.approx(expected)  # 58.0

    # Exact policy band boundary checks
    assert classify_risk_band(0.0) == RiskBand.ALLOW
    assert classify_risk_band(19.0) == RiskBand.ALLOW
    assert classify_risk_band(19.99) == RiskBand.ALLOW
    assert classify_risk_band(20.0) == RiskBand.ALLOW_ENHANCED_LOG
    assert classify_risk_band(39.0) == RiskBand.ALLOW_ENHANCED_LOG
    assert classify_risk_band(39.99) == RiskBand.ALLOW_ENHANCED_LOG
    assert classify_risk_band(40.0) == RiskBand.REQUIRE_VALIDATION
    assert classify_risk_band(59.0) == RiskBand.REQUIRE_VALIDATION
    assert classify_risk_band(59.99) == RiskBand.REQUIRE_VALIDATION
    assert classify_risk_band(60.0) == RiskBand.REQUIRE_HUMAN_APPROVAL
    assert classify_risk_band(79.0) == RiskBand.REQUIRE_HUMAN_APPROVAL
    assert classify_risk_band(79.99) == RiskBand.REQUIRE_HUMAN_APPROVAL
    assert classify_risk_band(80.0) == RiskBand.DENY
    assert classify_risk_band(100.0) == RiskBand.DENY

    # Invalid out-of-range or NaN inputs fail closed with ValueError
    for bad in (-0.1, 100.1, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="finite number"):
            classify_risk_band(bad)
        with pytest.raises(ValueError, match="finite number"):
            compute_composite_risk(
                impact=bad,
                blast_radius=10.0,
                sensitivity=10.0,
                uncertainty=10.0,
                contextual_risk=10.0,
            )


@pytest.mark.unit
def test_end_to_end_five_policy_bands_and_determinism() -> None:
    """Exercise real ProposedActions spanning all five §4.3 policy bands deterministically."""
    engine = RiskEngine(asset_inventory=_build_inventory())

    # Band 0-19: ALLOW (low-risk read-only on public lab asset, corroborated evidence)
    low_action = _make_action(
        tool_id="network.flow.read",
        mode="read_only",
        target_resource="host:lab-web-01",
        environment="lab",
        scope_type="single_ip",
    )
    low_ctx = RiskScoringContext(
        verified_evidence_confidence=0.95,
        corroboration_count=3,
        incident_severity="low",
    )
    low_result = engine.evaluate(low_action, low_ctx)
    assert low_result.band == RiskBand.ALLOW
    assert low_result.decision == "allow"
    assert low_result.composite_score < 20.0
    assert not low_result.prohibited
    # Determinism check: identical inputs produce bit-for-bit identical output
    assert engine.evaluate(low_action, low_ctx) == low_result

    # Band 20-39: ALLOW_ENHANCED_LOG (read-only on staging internal server)
    med_low_action = _make_action(
        tool_id="firewall.rules.read",
        mode="read_only",
        target_resource="host:stg-app-01",
        environment="staging",
        scope_type="single_host",
    )
    med_low_ctx = RiskScoringContext(
        verified_evidence_confidence=0.80,
        corroboration_count=2,
        incident_severity="medium",
    )
    med_low_result = engine.evaluate(med_low_action, med_low_ctx)
    assert med_low_result.band == RiskBand.ALLOW_ENHANCED_LOG
    assert med_low_result.decision == "allow_enhanced_log"
    assert 20.0 <= med_low_result.composite_score < 40.0

    # Band 40-59: REQUIRE_VALIDATION (reversible firewall block on staging subnet)
    val_action = _make_action(
        tool_id="firewall.apply_block_rule",
        mode="privileged_write",
        target_resource="host:stg-app-01",
        environment="staging",
        scope_type="subnet",
        estimated_affected_assets=3,
        reversible=True,
        sla_impact_risk="medium",
        parameters={"src_ip": "10.30.1.10", "dst_ip": "198.51.100.77", "action": "deny"},
    )
    val_ctx = RiskScoringContext(
        verified_evidence_confidence=0.85,
        corroboration_count=2,
        dependent_asset_count=1,
        incident_severity="high",
    )
    val_result = engine.evaluate(val_action, val_ctx)
    assert val_result.band == RiskBand.REQUIRE_VALIDATION
    assert val_result.decision == "require_validation"
    assert 40.0 <= val_result.composite_score < 60.0

    # Band 60-79: REQUIRE_HUMAN_APPROVAL (firewall change on prod firewall with moderate blast)
    appr_action = _make_action(
        tool_id="firewall.apply_block_rule",
        mode="privileged_write",
        target_resource="device:fw-prod-01",
        environment="prod",
        scope_type="service",
        estimated_affected_assets=4,
        reversible=True,
        sla_impact_risk="high",
        parameters={"src_ip": "10.100.0.50", "dst_ip": "198.51.100.77", "action": "deny"},
    )
    appr_ctx = RiskScoringContext(
        verified_evidence_confidence=0.75,
        corroboration_count=1,
        dependent_asset_count=2,
        incident_severity="high",
    )
    appr_result = engine.evaluate(appr_action, appr_ctx)
    assert appr_result.band == RiskBand.REQUIRE_HUMAN_APPROVAL
    assert appr_result.decision == "require_approval"
    assert 60.0 <= appr_result.composite_score < 80.0

    # Band 80-100: DENY (irreversible write on prod restricted DB with global blast)
    deny_action = _make_action(
        tool_id="endpoint.wipe_volume",
        mode="privileged_write",
        target_resource="server:prod-db-01",
        environment="prod",
        scope_type="global",
        estimated_affected_assets=20,
        reversible=False,
        sla_impact_risk="critical",
    )
    deny_ctx = RiskScoringContext(
        verified_evidence_confidence=0.30,
        corroboration_count=0,
        dependent_asset_count=10,
        incident_severity="critical",
        recent_policy_violations=2,
    )
    deny_result = engine.evaluate(deny_action, deny_ctx)
    assert deny_result.band == RiskBand.DENY
    assert deny_result.decision == "deny"
    assert deny_result.composite_score >= 80.0
    assert not deny_result.prohibited


@pytest.mark.unit
@pytest.mark.parametrize(
    "prohibited_tool",
    [
        "credential.export",
        "credentials.export",
        "firewall.disable_all",
        "firewall.disable",
        "audit.delete",
        "policy.self_modify",
        "secret.exfiltrate",
        "secrets.exfiltrate",
        "  CREDENTIAL.EXPORT  ",
    ],
)
def test_prohibited_actions_always_denied_regardless_of_low_risk_score(
    prohibited_tool: str,
) -> None:
    """Hard-coded PROHIBITED_ACTIONS return immediate DENY even when R is near 0."""
    assert isinstance(PROHIBITED_ACTIONS, frozenset)
    assert is_prohibited_tool(prohibited_tool)

    engine = RiskEngine(asset_inventory=_build_inventory())
    # Even disguised as read_only on a low-criticality public lab host with 100% confidence
    action = _make_action(
        tool_id=prohibited_tool,
        mode="read_only",
        target_resource="host:lab-web-01",
        environment="dev",
        scope_type="single_ip",
    )
    ctx = RiskScoringContext(
        verified_evidence_confidence=1.0,
        corroboration_count=5,
        incident_severity="info",
    )
    assessment = engine.evaluate(action, ctx)
    assert assessment.composite_score < 20.0
    assert assessment.prohibited is True
    assert assessment.prohibited_rule == prohibited_tool.strip().lower()
    assert assessment.band == RiskBand.DENY
    assert assessment.decision == "deny"


@pytest.mark.unit
def test_prohibited_parameter_payloads_and_anti_spoofing_invariants() -> None:
    """Verify bypass flags, allow-any-any rules, unknown assets, and env spoofing protections."""
    engine = RiskEngine(asset_inventory=_build_inventory())

    # 1. Firewall allow-any-any payload is hard-prohibited
    allow_any = _make_action(
        tool_id="firewall.apply_rule",
        mode="privileged_write",
        target_resource="host:lab-web-01",
        environment="lab",
        parameters={"src_ip": "0.0.0.0/0", "dst_ip": "0.0.0.0/0", "action": "allow"},
    )
    check_any = check_prohibited_action(allow_any)
    assert check_any.prohibited is True
    assert check_any.matched_rule == "firewall.allow_any_any"
    assert engine.evaluate(allow_any).band == RiskBand.DENY

    # 2. Parameter attempting governance bypass is hard-prohibited
    bypass_action = _make_action(
        tool_id="network.flow.read",
        mode="read_only",
        target_resource="host:lab-web-01",
        environment="lab",
        parameters={"nested": {"bypass_trust": True}},
    )
    bypass_result = engine.evaluate(bypass_action)
    assert bypass_result.prohibited is True
    assert bypass_result.prohibited_rule == "trust_engine.bypass"
    assert bypass_result.band == RiskBand.DENY

    # 3. Anti-spoofing: claiming environment="lab" on a known prod asset uses prod context (90)
    spoofed_env_action = _make_action(
        tool_id="network.flow.read",
        mode="read_only",
        target_resource="10.100.0.50",  # prod-db-01 IP
        environment="lab",
    )
    spoofed_result = engine.evaluate(
        spoofed_env_action,
        RiskScoringContext(verified_evidence_confidence=0.9, corroboration_count=2),
    )
    assert spoofed_result.contextual_risk.score >= 90.0
    assert spoofed_result.sensitivity.score >= 90.0
    assert any(
        "environment_override_from_inventory=prod" in f
        for f in spoofed_result.contextual_risk.factors
    )

    # 4. Uninventoried target fails conservatively high on sensitivity (criticality=75)
    unknown_action = _make_action(
        tool_id="network.flow.read",
        mode="read_only",
        target_resource="host:unmapped-mystery-box",
        environment="lab",
    )
    unknown_result = engine.evaluate(unknown_action)
    assert unknown_result.sensitivity.score == pytest.approx(75.0)
    assert any("uninventoried_asset" in f for f in unknown_result.sensitivity.factors)

    # 5. Wildcard parameter raises blast radius floor to >= 90
    wildcard_action = _make_action(
        tool_id="network.flow.read",
        mode="read_only",
        target_resource="host:lab-web-01",
        environment="lab",
        scope_type="single_ip",
        parameters={"target_cidr": "0.0.0.0/0"},
    )
    wildcard_result = engine.evaluate(wildcard_action)
    assert wildcard_result.blast_radius.score >= 90.0
