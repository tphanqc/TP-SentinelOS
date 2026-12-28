"""Atomic skill package installer with provenance, static scan, and sandboxed evaluation gate."""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from core.configuration.settings import EnvironmentProfile
from skills.framework.manifest import SkillManifest, load_skill_manifest
from skills.framework.sandbox_runner import build_scrubbed_environment
from skills.framework.scanner import SkillScanReport, SkillStaticScanner
from skills.framework.signing import (
    MANIFEST_FILENAME,
    ProvenanceVerificationResult,
    SkillProvenanceError,
    TrustedPublisherKeyring,
    UnsafePackagePathError,
    verify_skill_package,
)

# Isolated worker executing a skill's bundled `evaluation.test_suite` inside `python -I`.
_EVAL_WORKER_BOOTSTRAP = r"""
import importlib.util
import inspect
import json
import os
import resource
import sys
import traceback
import unittest


def _apply_limits(max_memory_mb: int, timeout_seconds: int) -> None:
    cpu_limit = max(2, int(timeout_seconds) + 1)
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
    except (OSError, ValueError):
        pass

    mem_bytes = int(max_memory_mb) * 1024 * 1024
    for rlimit_name in ("RLIMIT_AS", "RLIMIT_DATA"):
        limit_const = getattr(resource, rlimit_name, None)
        if limit_const is None:
            continue
        try:
            soft, hard = resource.getrlimit(limit_const)
            target = mem_bytes if hard == resource.RLIM_INFINITY else min(mem_bytes, hard)
            if target > 0 and (soft == resource.RLIM_INFINITY or target < soft):
                resource.setrlimit(limit_const, (target, hard))
        except (OSError, ValueError):
            pass


def _install_ro_hook() -> None:
    blocked = {
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.mkdir",
        "os.rename",
        "os.replace",
        "os.chmod",
        "os.chown",
        "os.system",
        "os.posix_spawn",
        "os.fork",
        "subprocess.Popen",
        "socket.connect",
        "socket.bind",
    }

    def _hook(event: str, args: tuple[object, ...]) -> None:
        if event in blocked:
            raise PermissionError(f"SANDBOX_EVAL_BLOCKED: '{event}' forbidden in read_only")
        if event == "open" and len(args) >= 2:
            mode = args[1]
            if isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+")):
                raise PermissionError(
                    f"SANDBOX_EVAL_BLOCKED: write open(mode={mode!r}) forbidden in read_only"
                )

    sys.addaudithook(_hook)


def _main() -> int:
    req = json.loads(sys.stdin.read())
    skill_dir = str(req["skill_dir"])
    test_file = str(req["test_file"])
    mode = str(req["execution_mode"])
    _apply_limits(int(req["max_memory_mb"]), int(req["timeout_seconds"]))

    sys.path.insert(0, skill_dir)
    spec = importlib.util.spec_from_file_location("_sentinel_skill_eval", test_file)
    if spec is None or spec.loader is None:
        sys.stdout.write(json.dumps({"passed": False, "tests_run": 0, "failures": ["Load error"]}))
        return 1

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    if mode == "read_only":
        _install_ro_hook()

    tests_run = 0
    failures: list[str] = []

    # 1. Execute unittest.TestCase subclasses
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    if suite.countTestCases() > 0:
        result = unittest.TestResult()
        suite.run(result)
        tests_run += result.testsRun
        for test_case, tb in result.failures + result.errors:
            failures.append(f"{test_case}: {tb.strip().splitlines()[-1]}")

    # 2. Execute top-level test_* functions
    for name, obj in sorted(inspect.getmembers(module, inspect.isfunction)):
        if not name.startswith("test_"):
            continue
        tests_run += 1
        try:
            obj()
        except Exception as exc:
            last_line = traceback.format_exc(limit=3).strip().splitlines()[-1]
            failures.append(f"{name}: {type(exc).__name__}: {exc} ({last_line})")

    if tests_run == 0:
        failures.append("Evaluation test_suite contained zero executable tests")

    payload = {
        "passed": len(failures) == 0 and tests_run > 0,
        "tests_run": tests_run,
        "failures": failures,
    }
    sys.stdout.write(json.dumps(payload, separators=(",", ":")))
    sys.stdout.flush()
    return 0 if payload["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(_main())
"""


class SkillSecurityRejectedError(PermissionError):
    """Raised when a skill fails provenance, signature, path-safety, or static AST checks."""


class SkillEvaluationFailedError(RuntimeError):
    """Raised when a skill's mandatory install-time evaluation test suite fails or times out."""


class SkillEvaluationReport(BaseModel):
    """Structured result of running a skill's install-time evaluation test suite."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    required: bool
    executed: bool
    passed: bool
    tests_run: int = Field(default=0, ge=0)
    failures: tuple[str, ...] = ()
    duration_ms: float = Field(default=0.0, ge=0.0)


class StagedSkillArtifact(BaseModel):
    """Verified, scanned, evaluated, and atomically installed skill package artifact."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    manifest: SkillManifest
    install_path: Path
    provenance: ProvenanceVerificationResult
    scan_report: SkillScanReport
    evaluation_report: SkillEvaluationReport


def _safe_copy_tree(source_dir: Path, dest_dir: Path) -> None:
    """Copy `source_dir` into `dest_dir` while strictly rejecting symlinks and path escapes."""
    src_root = source_dir.resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    for item in sorted(source_dir.rglob("*")):
        rel = item.relative_to(source_dir)
        if "__pycache__" in rel.parts or item.suffix == ".pyc":
            continue
        if item.is_symlink():
            msg = f"Symlink forbidden during skill installation: {rel}"
            raise UnsafePackagePathError(msg)
        try:
            item.resolve().relative_to(src_root)
        except ValueError as exc:
            msg = f"Source path escapes package root: {rel}"
            raise UnsafePackagePathError(msg) from exc

        target = dest_dir / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def _resolve_test_suite(skill_dir: Path, manifest: SkillManifest) -> tuple[Path, Path]:
    root = skill_dir.resolve()
    candidate = (skill_dir / manifest.evaluation.test_suite).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        msg = f"Evaluation test_suite escapes skill directory: {manifest.evaluation.test_suite}"
        raise SkillSecurityRejectedError(msg) from exc
    if not candidate.exists() or not candidate.is_file():
        msg = (
            f"Skill '{manifest.name}' declares evaluation.required=True but test_suite "
            f"'{manifest.evaluation.test_suite}' does not exist"
        )
        raise SkillEvaluationFailedError(msg)
    return root, candidate


async def run_sandboxed_test_suite(
    skill_dir: Path,
    manifest: SkillManifest,
    *,
    python_executable: str | None = None,
) -> SkillEvaluationReport:
    """Run a skill's bundled `evaluation.test_suite` inside an isolated `python -I` subprocess."""
    if not manifest.evaluation.required:
        return SkillEvaluationReport(
            required=False,
            executed=False,
            passed=True,
            tests_run=0,
            failures=(),
            duration_ms=0.0,
        )

    resolved_dir, test_file = await asyncio.to_thread(_resolve_test_suite, skill_dir, manifest)
    py_exe = python_executable or sys.executable
    timeout_sec = float(manifest.execution.timeout_seconds)

    req_bytes = json.dumps(
        {
            "skill_dir": str(resolved_dir),
            "test_file": str(test_file),
            "execution_mode": manifest.execution.mode,
            "max_memory_mb": manifest.execution.max_memory_mb,
            "timeout_seconds": manifest.execution.timeout_seconds,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="sentinel-skill-eval-") as tmp_dir:
        scrubbed_env = build_scrubbed_environment(manifest, temp_dir=tmp_dir)
        proc = await asyncio.create_subprocess_exec(
            py_exe,
            "-I",
            "-c",
            _EVAL_WORKER_BOOTSTRAP,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=tmp_dir,
            env=scrubbed_env,
        )
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(req_bytes),
                timeout=timeout_sec,
            )
        except TimeoutError as exc:
            proc.kill()
            await proc.wait()
            msg = (
                f"Skill '{manifest.name}' evaluation test suite timed out "
                f"after {timeout_sec:.1f}s"
            )
            raise SkillEvaluationFailedError(msg) from exc

    duration_ms = round((time.perf_counter() - start) * 1000.0, 3)
    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()[:1024]

    try:
        parsed = json.loads(stdout_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        msg = (
            f"Skill '{manifest.name}' evaluation runner crashed (exit={proc.returncode}): "
            f"{stderr_text or 'invalid output'}"
        )
        raise SkillEvaluationFailedError(msg) from exc

    passed = bool(parsed.get("passed", False)) and proc.returncode == 0
    tests_run = int(parsed.get("tests_run", 0))
    failures = tuple(str(item) for item in parsed.get("failures", []))

    report = SkillEvaluationReport(
        required=True,
        executed=True,
        passed=passed,
        tests_run=tests_run,
        failures=failures,
        duration_ms=duration_ms,
    )
    if not report.passed:
        summary = "; ".join(failures[:3]) or stderr_text or "evaluation failed"
        msg = f"Skill '{manifest.name}@{manifest.version}' failed evaluation gate: {summary}"
        raise SkillEvaluationFailedError(msg)
    return report


class SkillPackageInstaller:
    """Runs provenance verification, static scanning, sandboxed evaluation, and atomic staging."""

    def __init__(
        self,
        *,
        keyring: TrustedPublisherKeyring,
        env: EnvironmentProfile = "prod",
        install_root: Path | None = None,
        require_signature: bool | None = None,
        scanner: SkillStaticScanner | None = None,
        python_executable: str | None = None,
    ) -> None:
        self._keyring = keyring
        self._env = env
        self._install_root = install_root
        self._require_signature = require_signature
        self._scanner = scanner or SkillStaticScanner()
        self._python_executable = python_executable

    def _verify_and_scan_sync(
        self,
        source_dir: Path,
    ) -> tuple[SkillManifest, ProvenanceVerificationResult, SkillScanReport, Path]:
        manifest_path = source_dir / MANIFEST_FILENAME
        if not manifest_path.exists():
            msg = f"Skill package missing {MANIFEST_FILENAME}: {source_dir}"
            raise SkillSecurityRejectedError(msg)

        try:
            manifest = load_skill_manifest(manifest_path)
            provenance = verify_skill_package(
                source_dir,
                keyring=self._keyring,
                env=self._env,
                require_signature=self._require_signature,
            )
        except SkillProvenanceError as exc:
            raise SkillSecurityRejectedError(str(exc)) from exc

        scan_report = self._scanner.scan_package(source_dir, manifest=manifest)
        if not scan_report.passed:
            summary = "; ".join(
                f"{v.file_path}:{v.line} [{v.rule_id}] {v.message}"
                for v in scan_report.violations[:3]
            )
            msg = f"Skill '{manifest.name}' rejected by static AST security scanner: {summary}"
            raise SkillSecurityRejectedError(msg)

        return manifest, provenance, scan_report, source_dir.resolve()

    def _stage_copy_sync(self, source_dir: Path) -> Path:
        assert self._install_root is not None
        staging_dir = self._install_root / ".staging" / uuid4().hex
        _safe_copy_tree(source_dir, staging_dir)
        return staging_dir

    def _commit_staged_sync(self, staging_dir: Path, manifest: SkillManifest) -> Path:
        assert self._install_root is not None
        target_dir = self._install_root / manifest.name / manifest.version
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        if target_dir.exists():
            shutil.rmtree(target_dir)
        staging_dir.rename(target_dir)
        return target_dir

    def _cleanup_path_sync(self, path: Path) -> None:
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)

    def _remove_managed_sync(self, install_path: Path) -> None:
        if self._install_root is None:
            return
        root_resolved = self._install_root.resolve()
        target_resolved = install_path.resolve()
        try:
            target_resolved.relative_to(root_resolved)
        except ValueError:
            return
        self._cleanup_path_sync(target_resolved)

    async def install_package(self, source_dir: Path) -> StagedSkillArtifact:
        """Verify, scan, evaluate in sandbox, and atomically stage/install a skill package."""
        manifest, provenance, scan_report, resolved_source = await asyncio.to_thread(
            self._verify_and_scan_sync, source_dir
        )

        if self._install_root is None:
            eval_report = await run_sandboxed_test_suite(
                resolved_source,
                manifest,
                python_executable=self._python_executable,
            )
            return StagedSkillArtifact(
                manifest=manifest,
                install_path=resolved_source,
                provenance=provenance,
                scan_report=scan_report,
                evaluation_report=eval_report,
            )

        staging_dir = await asyncio.to_thread(self._stage_copy_sync, resolved_source)
        try:
            eval_report = await run_sandboxed_test_suite(
                staging_dir,
                manifest,
                python_executable=self._python_executable,
            )
            final_path = await asyncio.to_thread(
                self._commit_staged_sync, staging_dir, manifest
            )
        except Exception:
            await asyncio.to_thread(self._cleanup_path_sync, staging_dir)
            raise

        return StagedSkillArtifact(
            manifest=manifest,
            install_path=final_path,
            provenance=provenance,
            scan_report=scan_report,
            evaluation_report=eval_report,
        )

    async def remove_installed_path(self, install_path: Path) -> None:
        """Cleanly remove a managed skill directory inside `install_root`."""
        await asyncio.to_thread(self._remove_managed_sync, install_path)
