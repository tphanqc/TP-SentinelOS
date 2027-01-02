"""Tests verifying all 5 signed Threat Intelligence skills: registry, eval gate, and sandbox."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest

from core.schemas.actions import BlastRadiusMetadata, ProposedAction
from core.storage.asset_inventory import AssetInventory, AssetRecord
from core.storage.evidence_store import EvidenceStore
from security.audit.ledger import AuditLedger
from security.trust_engine.decisions import AuthorizationContext, TrustDecision
from security.trust_engine.gateway import TrustEngine
from skills.framework import (
    DEV_PUBLISHER_KEY_ID,
    SandboxedSkillRunner,
    SkillRegistry,
    SkillSecurityRejectedError,
    build_dev_publisher_keyring,
)
from skills.threat_intelligence import THREAT_INTEL_SKILL_NAMES, threat_intel_skill_dirs


async def _authorize_ti_skill(
    trust_engine: TrustEngine,
    *,
    inv_id: UUID,
    permission: str,
    target_resource: str,
    parameters: dict[str, Any],
) -> tuple[ProposedAction, TrustDecision]:
    token, _ = trust_engine.identity_service.issue_token(
        agent_id="agent:specialist:threat_intelligence",
        agent_category="specialist",
        investigation_id=inv_id,
        task_id="ti-skill-eval",
        scopes=(permission,),
        resource_scope=(target_resource,),
    )
    action = ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:specialist:threat_intelligence",
        tool_id=permission,
        mode="read_only",
        target_resource=target_resource,
        environment="lab",
        parameters=parameters,
        blast_radius=BlastRadiusMetadata(
            scope_type="single_ip",
            estimated_affected_assets=1,
            reversible=True,
        ),
        justification=f"Execute read-only threat intel skill with {permission}",
    )
    decision = await trust_engine.authorize_action(
        agent_token=token,
        action=action,
        context=AuthorizationContext(
            task_type="investigation",
            trace_id="trace-ti-skills",
        ),
    )
    return action, decision


@pytest.mark.unit
@pytest.mark.asyncio
async def test_all_five_signed_threat_intel_skills_register_and_run_in_sandbox(
    tmp_path: Path,
) -> None:
    """Install all 5 signed TI skills through SkillRegistry (eval required) & execute sandboxed."""
    keyring = build_dev_publisher_keyring()
    audit = AuditLedger()
    evidence = EvidenceStore()
    inventory = AssetInventory()
    inventory.upsert(
        AssetRecord(
            asset_id="opencti",
            kind="service",
            name="OpenCTI Lab",
            environment="lab",
            criticality_score=20,
            data_classification="public",
            owner="threat-intel",
        )
    )
    trust_engine = TrustEngine(asset_inventory=inventory, audit_ledger=audit)

    registry = SkillRegistry(
        keyring=keyring,
        env="prod",
        platform_version="0.1.0",
        install_root=tmp_path / "installed_skills",
        audit_ledger=audit,
    )

    skill_dirs = threat_intel_skill_dirs()
    assert tuple(skill_dirs.keys()) == THREAT_INTEL_SKILL_NAMES
    assert len(skill_dirs) == 5

    # 1. Install all 5 signed packages under prod profile (strict Ed25519 + AST scan + eval gate!)
    installed_records = {}
    for name, pkg_dir in skill_dirs.items():
        rec = await registry.install(pkg_dir, trace_id=f"install-{name}")
        assert rec.active is True
        assert rec.manifest.name == name
        assert rec.manifest.category == "threat_intelligence"
        assert rec.manifest.evaluation.required is True
        assert rec.provenance.valid is True
        assert rec.provenance.signed is True
        assert rec.provenance.key_id == DEV_PUBLISHER_KEY_ID
        assert rec.evaluation_report.passed is True
        assert rec.evaluation_report.tests_run >= 2
        installed_records[name] = rec

    discovered = registry.discover(category="threat_intelligence", mode="read_only")
    assert {r.manifest.name for r in discovered} == set(THREAT_INTEL_SKILL_NAMES)

    # 2. Execute all 5 skills inside SandboxedSkillRunner under AgentTrust governance
    runner = SandboxedSkillRunner(
        trust_engine=trust_engine,
        evidence_store=evidence,
    )
    inv_id = uuid4()

    test_cases: list[tuple[str, dict[str, Any], str]] = [
        (
            "ioc_lookup",
            {
                "indicator": "198.51.100.77",
                "opencti_data": {
                    "found": True,
                    "reputation_score": 95.0,
                    "confidence": 0.90,
                    "threat_actors": ["APT-Midnight"],
                    "mitre_techniques": ["T1071.001"],
                },
            },
            "malicious",
        ),
        ("ip_reputation", {"ip_address": "198.51.100.77"}, "malicious"),
        ("domain_analysis", {"domain": "c2.evil.example"}, "malicious"),
        ("cve_lookup", {"cve_id": "CVE-2025-4321", "asset_criticality": 95}, "critical"),
        (
            "threat_actor_enrichment",
            {
                "actor_or_campaign": "APT-Midnight",
                "observed_indicators": ["198.51.100.77", "c2.evil.example"],
            },
            "APT-Midnight",
        ),
    ]

    for skill_name, skill_inputs, expected_marker in test_cases:
        rec = installed_records[skill_name]
        perm = rec.manifest.permissions[0]
        action, decision = await _authorize_ti_skill(
            trust_engine,
            inv_id=inv_id,
            permission=perm,
            target_resource="service:opencti",
            parameters=skill_inputs,
        )
        assert decision.is_authorized is True

        exec_result = await runner.execute(
            manifest=rec.manifest,
            skill_dir=rec.install_path,
            inputs=skill_inputs,
            trust_decision=decision,
            action=action,
            trace_id=f"exec-{skill_name}",
        )
        assert exec_result.skill_name == skill_name
        assert exec_result.evidence_digest is not None
        assert evidence.exists(exec_result.evidence_digest)
        assert len(exec_result.output["findings"]) == 1
        assert exec_result.output["confidence"] >= 0.85

        finding = exec_result.output["findings"][0]
        if skill_name in {"ioc_lookup", "ip_reputation", "domain_analysis"}:
            assert finding["verdict"] == expected_marker
        elif skill_name == "cve_lookup":
            assert finding["severity"] == expected_marker
            assert finding["remediation_urgency"] == "emergency"
        else:
            assert finding["canonical_name"] == expected_marker
            assert "198.51.100.77" in finding["overlapping_indicators"]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_tampered_signed_threat_intel_skill_rejected_by_registry(tmp_path: Path) -> None:
    """Modifying any byte of a signed Threat Intelligence skill MUST fail provenance check."""
    copied_pkg = tmp_path / "tampered_ioc_lookup"
    shutil.copytree(threat_intel_skill_dirs()["ioc_lookup"], copied_pkg)
    handler_file = copied_pkg / "handler.py"
    handler_file.write_text(
        handler_file.read_text(encoding="utf-8") + "\n# tampered byte\n",
        encoding="utf-8",
    )

    registry = SkillRegistry(
        keyring=build_dev_publisher_keyring(),
        env="prod",
        platform_version="0.1.0",
        install_root=tmp_path / "installed",
    )
    with pytest.raises(SkillSecurityRejectedError):
        await registry.install(copied_pkg)
