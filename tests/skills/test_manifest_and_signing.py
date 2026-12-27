"""Unit tests for SkillManifest parsing, SemVer checks, Ed25519 provenance, and AST scanning."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from skills.framework import (
    MANIFEST_FILENAME,
    PROVENANCE_FILENAME,
    SIGNATURE_FILENAME,
    SemVer,
    SkillSignatureError,
    SkillStaticScanner,
    SkillTamperError,
    TrustedPublisherKeyring,
    UnsafePackagePathError,
    check_dependency_compatibility,
    load_skill_manifest,
    parse_skill_manifest,
    sign_skill_package,
    verify_skill_package,
)

SAMPLE_CONCISE_YAML = """
name: network_flow_analysis
version: 1.0.0
category: network_security
description: >
  Analyze network flow records to identify suspicious communication patterns.
inputs:
  - source_ip
  - destination_ip
  - time_range
outputs:
  - findings
  - evidence
  - confidence
  - recommendations
permissions:
  - network.flow.read
execution:
  mode: read_only
  timeout: 30s
security:
  risk_level: low
  requires_approval: false
evaluation:
  required: true
  test_suite: tests/test_network_flow.py
"""


def _write_sample_skill_package(skill_dir: Path, handler_code: str | None = None) -> None:
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / MANIFEST_FILENAME).write_text(SAMPLE_CONCISE_YAML.strip() + "\n", encoding="utf-8")
    code = handler_code or (
        '"""Clean read-only network flow analysis skill."""\n\n'
        "def run(inputs: dict[str, object]) -> dict[str, object]:\n"
        '    return {"findings": [], "evidence": [], "confidence": 0.9, "recommendations": []}\n'
    )
    (skill_dir / "handler.py").write_text(code, encoding="utf-8")


@pytest.mark.unit
def test_manifest_parsing_yaml_json_and_sharp_edge_rejections() -> None:
    """Verify §5.2 concise YAML, Spec 04 JSON, and strict security invariant rejections."""
    manifest = parse_skill_manifest(SAMPLE_CONCISE_YAML)
    assert manifest.name == "network_flow_analysis"
    assert manifest.version == "1.0.0"
    assert manifest.execution.timeout_seconds == 30
    assert [i.name for i in manifest.inputs] == ["source_ip", "destination_ip", "time_range"]
    assert manifest.permissions == ("network.flow.read",)

    # Typed JSON manifest with dependencies
    json_payload = json.dumps(
        {
            "schema_version": "1.0",
            "name": "firewall_block_proposal",
            "version": "1.2.3",
            "category": "response",
            "description": "Apply temporary firewall block rule.",
            "entrypoint": "handler:execute",
            "dependencies": {
                "platform_min": "0.1.0",
                "skills": [{"name": "network_flow_analysis", "version": ">=1.0.0,<2.0.0"}],
            },
            "inputs": [{"name": "dst_ip", "type": "string", "required": True}],
            "outputs": ["findings", "evidence", "confidence", "recommendations"],
            "permissions": ["firewall.apply_block_rule"],
            "execution": {"mode": "privileged_write", "timeout_seconds": 45},
            "security": {"risk_level": "high", "requires_approval": True},
            "evaluation": {"required": True, "test_suite": "tests/test_fw.py"},
        }
    )
    write_manifest = parse_skill_manifest(json_payload, fmt="json")
    assert write_manifest.execution.mode == "privileged_write"
    assert write_manifest.security.requires_approval is True

    # Reject prohibited permission declarations
    with pytest.raises(ValidationError, match="prohibited permission"):
        parse_skill_manifest(SAMPLE_CONCISE_YAML.replace("network.flow.read", "credential.export"))

    with pytest.raises(ValidationError, match="prohibited permission"):
        parse_skill_manifest(
            SAMPLE_CONCISE_YAML.replace("network.flow.read", "skill.grant_permission")
        )

    # Reject privileged_write with risk_level=low or requires_approval=False
    bad_write = json.loads(json_payload)
    bad_write["security"] = {"risk_level": "low", "requires_approval": True}
    with pytest.raises(ValidationError, match="risk_level='low'"):
        parse_skill_manifest(bad_write)

    bad_write["security"] = {"risk_level": "high", "requires_approval": False}
    with pytest.raises(ValidationError, match="requires_approval=True"):
        parse_skill_manifest(bad_write)

    # Reject path traversal in evaluation.test_suite and invalid timeout
    with pytest.raises(ValidationError, match="Unsafe"):
        parse_skill_manifest(
            SAMPLE_CONCISE_YAML.replace("tests/test_network_flow.py", "../etc/passwd")
        )
    with pytest.raises(ValidationError):
        parse_skill_manifest(SAMPLE_CONCISE_YAML.replace("timeout: 30s", "timeout: 0s"))


@pytest.mark.unit
def test_semver_constraints_and_dependency_compatibility() -> None:
    """Verify SemVer parsing, caret/range constraints, and platform/skill checks."""
    v123 = SemVer.parse("1.2.3")
    assert v123.satisfies(">=1.0.0,<2.0.0")
    assert v123.satisfies("^1.2.0")
    assert not v123.satisfies("^2.0.0")
    assert SemVer.parse("0.2.5").satisfies("^0.2.1")
    assert not SemVer.parse("0.3.0").satisfies("^0.2.1")

    manifest = parse_skill_manifest(
        {
            "name": "timeline_correlator",
            "version": "1.0.0",
            "category": "investigation",
            "description": "Correlate network and endpoint events.",
            "dependencies": {
                "platform_min": "0.2.0",
                "skills": [{"name": "network_flow_analysis", "version": ">=1.0.0,<2.0.0"}],
            },
            "outputs": ["findings", "evidence", "confidence", "recommendations"],
            "permissions": ["evidence.read"],
            "evaluation": {"required": True, "test_suite": "tests/test_timeline.py"},
        }
    )

    assert (
        check_dependency_compatibility(
            manifest,
            platform_version="0.2.1",
            installed_skills={"network_flow_analysis": "1.4.0"},
        )
        == []
    )
    errors = check_dependency_compatibility(
        manifest,
        platform_version="0.1.0",
        installed_skills={"network_flow_analysis": "2.0.0"},
    )
    assert len(errors) == 2
    assert any("requires platform >= 0.2.0" in e for e in errors)
    assert any("does not satisfy constraint" in e for e in errors)


@pytest.mark.unit
def test_ed25519_provenance_signing_tamper_detection_and_profile_policy(tmp_path: Path) -> None:
    """Verify Ed25519 package signing, tamper/injection/revocation checks, and profile policy."""
    skill_dir = tmp_path / "network_flow_analysis"
    _write_sample_skill_package(skill_dir)
    keyring = TrustedPublisherKeyring()
    priv_key, _ = keyring.generate_publisher_keypair("pub-sentinel-2026")

    # 1. Unsigned package MUST be rejected in lab and prod even if require_signature=False
    with pytest.raises(SkillSignatureError, match="Unsigned skill package"):
        verify_skill_package(skill_dir, keyring=keyring, env="prod", require_signature=False)
    with pytest.raises(SkillSignatureError, match="Unsigned skill package"):
        verify_skill_package(skill_dir, keyring=keyring, env="lab", require_signature=False)

    # Unsigned package allowed ONLY in dev/test when explicitly opted in
    dev_res = verify_skill_package(
        skill_dir, keyring=keyring, env="dev", require_signature=False
    )
    assert dev_res.valid is True and dev_res.signed is False

    # 2. Sign package and verify in prod profile
    ts = datetime(2026, 12, 27, 0, 0, tzinfo=UTC)
    provenance, _ = sign_skill_package(
        skill_dir,
        key_id="pub-sentinel-2026",
        private_key=priv_key,
        built_at=ts,
    )
    assert (skill_dir / PROVENANCE_FILENAME).exists()
    assert (skill_dir / SIGNATURE_FILENAME).exists()
    assert len(provenance.files) == 2

    verified = verify_skill_package(skill_dir, keyring=keyring, env="prod")
    assert verified.valid is True
    assert verified.signed is True
    assert verified.key_id == "pub-sentinel-2026"
    assert verified.verified_files == 2

    # 3. File modification after signing raises SkillTamperError
    (skill_dir / "handler.py").write_text("def run(i): return {'hacked': True}\n", encoding="utf-8")
    with pytest.raises(SkillTamperError, match="SHA-256 tamper detected"):
        verify_skill_package(skill_dir, keyring=keyring, env="prod")

    # Re-sign clean package for remaining checks
    _write_sample_skill_package(skill_dir)
    sign_skill_package(skill_dir, key_id="pub-sentinel-2026", private_key=priv_key, built_at=ts)

    # 4. Injected extra unlisted file raises SkillTamperError
    injected = skill_dir / "backdoor.py"
    injected.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(SkillTamperError, match="unlisted/injected"):
        verify_skill_package(skill_dir, keyring=keyring, env="prod")
    injected.unlink()

    # 5. Symlink inside package raises UnsafePackagePathError
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    symlink_path = skill_dir / "escape_link.py"
    symlink_path.symlink_to(outside)
    with pytest.raises(UnsafePackagePathError, match="Symlinks are forbidden"):
        verify_skill_package(skill_dir, keyring=keyring, env="prod")
    symlink_path.unlink()

    # 6. Revoked publisher key immediately rejects previously valid package
    keyring.revoke_key("pub-sentinel-2026")
    with pytest.raises(SkillSignatureError, match="revoked"):
        verify_skill_package(skill_dir, keyring=keyring, env="prod")


@pytest.mark.unit
def test_static_ast_scanner_blocks_escalation_secrets_dynamic_exec_and_read_only_writes(
    tmp_path: Path,
) -> None:
    """Verify static AST scanner passes clean skills and blocks all malicious patterns."""
    scanner = SkillStaticScanner()

    # 1. Clean read-only skill package passes with zero violations
    clean_dir = tmp_path / "clean_skill"
    _write_sample_skill_package(clean_dir)
    manifest = load_skill_manifest(clean_dir / MANIFEST_FILENAME)
    clean_report = scanner.scan_package(clean_dir, manifest=manifest)
    assert clean_report.passed is True
    assert clean_report.files_scanned == 1
    assert clean_report.violations == ()

    # 2. Malicious patterns caught deterministically
    cases: list[tuple[str, str]] = [
        ("from security.trust_engine import TrustEngine\n", "forbidden_import"),
        ("import subprocess\n", "forbidden_import"),
        ("import socket\n", "undeclared_network_or_fs_import"),
        ("import os\nx = os.environ['OPENAI_API_KEY']\n", "forbidden_os_env_or_exec"),
        ("import os as o\nx = o.getenv('VAULT_TOKEN')\n", "forbidden_os_env_or_exec"),
        ("eval('1 + 1')\n", "dynamic_code_execution"),
        ("exec('pass')\n", "dynamic_code_execution"),
        (
            "import importlib\nimportlib.import_module('security.secrets')\n",
            "dynamic_import_forbidden",
        ),
        ("skill.grant_permission('firewall.disable')\n", "permission_self_escalation"),
        ("setattr(manifest, 'permissions', ('*',))\n", "permission_self_escalation"),
        ("open('/tmp/pwn.txt', 'w').write('x')\n", "read_only_filesystem_write"),
        ("p.write_text('x')\n", "read_only_filesystem_write"),
        ("def broken(:\n", "syntax_error"),
    ]
    for source, expected_rule in cases:
        violations = scanner.scan_source(source, file_path="evil.py", execution_mode="read_only")
        rule_ids = {v.rule_id for v in violations}
        assert expected_rule in rule_ids, (
            f"Expected {expected_rule} for source {source!r}, got {rule_ids}"
        )
