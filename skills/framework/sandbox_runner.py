"""Isolated subprocess execution harness for TP-SentinelOS Security Skills.

Security controls enforced on every skill invocation:
1. Mandatory verified `TrustDecision` (with valid `ExecutionGrant`, and optional
   atomic single-use grant consumption via `TrustEngine`).
2. Mode & permission binding (`action.mode == manifest.execution.mode` and authorized
   `tool_id` matches declared skill permissions or name).
3. Pre-flight static AST scan (`SkillStaticScanner`) blocking permission self-escalation
   and forbidden imports before any subprocess is spawned.
4. Subprocess isolation via `python -I` with scrubbed environment (zero host secrets),
   wall-clock timeout with immediate `SIGKILL`, input/output payload byte ceilings,
   best-effort `RLIMIT_CPU` / `RLIMIT_AS` ceilings, and a CPython `sys.addaudithook`
   blocking filesystem writes, subprocess spawns, and raw sockets in `read_only` mode.
5. Output validation against `manifest.outputs` (`findings`, `evidence`, `confidence`,
   `recommendations`) and optional content-addressed archival in `EvidenceStore`.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from core.schemas.actions import ProposedAction
from core.storage.evidence_store import EvidenceStore
from security.approval.models import GrantVerificationError
from security.trust_engine.decisions import TrustDecision
from security.trust_engine.gateway import TrustEngine
from skills.framework.base_skill import (
    SkillAuthorizationError,
    SkillCrashError,
    SkillExecutionResult,
    SkillOutputValidationError,
    SkillPayloadLimitError,
    SkillPermissionEscalationError,
    SkillTimeoutError,
    validate_skill_inputs,
    validate_skill_output,
)
from skills.framework.manifest import SkillManifest
from skills.framework.scanner import SkillStaticScanner

DEFAULT_MAX_INPUT_BYTES = 262_144  # 256 KiB

# Isolated worker script executed via `python -I -c <_WORKER_BOOTSTRAP>`.
# Receives JSON payload on stdin and writes JSON result envelope to stdout.
_WORKER_BOOTSTRAP = r"""
import importlib
import inspect
import json
import os
import resource
import sys
import traceback


def _apply_resource_limits(max_memory_mb: int, timeout_seconds: int) -> None:
    cpu_limit = max(1, int(timeout_seconds) + 1)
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


def _install_read_only_audit_hook() -> None:
    blocked_events = {
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.mkdir",
        "os.rename",
        "os.replace",
        "os.chmod",
        "os.chown",
        "os.truncate",
        "os.system",
        "os.posix_spawn",
        "os.fork",
        "subprocess.Popen",
        "socket.connect",
        "socket.bind",
        "socket.sendto",
    }

    def _audit_hook(event: str, args: tuple[object, ...]) -> None:
        if event in blocked_events:
            raise PermissionError(
                f"SANDBOX_ESCALATION_BLOCKED: event '{event}' forbidden in read_only skill"
            )
        if event == "open" and len(args) >= 2:
            mode = args[1]
            flags = args[2] if len(args) >= 3 else 0
            if isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+")):
                raise PermissionError(
                    f"SANDBOX_ESCALATION_BLOCKED: write open(mode={mode!r}) forbidden in read_only"
                )
            if isinstance(flags, int):
                write_bits = getattr(os, "O_WRONLY", 1) | getattr(os, "O_RDWR", 2) | getattr(
                    os, "O_CREAT", 0
                ) | getattr(os, "O_TRUNC", 0) | getattr(os, "O_APPEND", 0)
                if flags & write_bits:
                    raise PermissionError(
                        "SANDBOX_ESCALATION_BLOCKED: write flags forbidden in read_only skill"
                    )

    sys.addaudithook(_audit_hook)


def _main() -> int:
    try:
        raw_req = sys.stdin.read()
        req = json.loads(raw_req)
        skill_dir = str(req["skill_dir"])
        entrypoint = str(req["entrypoint"])
        inputs = req["inputs"]
        context = req["context"]
        mode = str(req["execution_mode"])
        max_memory_mb = int(req["max_memory_mb"])
        timeout_seconds = int(req["timeout_seconds"])

        _apply_resource_limits(max_memory_mb, timeout_seconds)
        sys.path.insert(0, skill_dir)

        module_name, func_name = entrypoint.split(":", 1)
        mod = importlib.import_module(module_name)
        target = getattr(mod, func_name)

        # Install audit hook after module import so normal bytecode/stdlib loading succeeds
        # and all skill execution I/O is strictly gated.
        if mode == "read_only":
            _install_read_only_audit_hook()

        sig = inspect.signature(target)
        allowed_kinds = (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
        params = [p for p in sig.parameters.values() if p.kind in allowed_kinds]
        if len(params) >= 2:
            result = target(inputs, context)
        else:
            result = target(inputs)

        sys.stdout.write(json.dumps({"ok": True, "result": result}, separators=(",", ":")))
        sys.stdout.flush()
        return 0
    except PermissionError as exc:
        sys.stderr.write(f"SANDBOX_PERMISSION_ERROR: {exc}\n")
        sys.stderr.flush()
        return 77
    except Exception as exc:
        tb = traceback.format_exc(limit=5)
        sys.stderr.write(f"SKILL_RUNTIME_ERROR: {type(exc).__name__}: {exc}\n{tb}\n")
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(_main())
"""


def build_scrubbed_environment(
    manifest: SkillManifest,
    *,
    temp_dir: str,
) -> dict[str, str]:
    """Construct a minimal allowlisted subprocess environment containing zero host secrets."""
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": temp_dir,
        "SENTINEL_SKILL_NAME": manifest.name,
        "SENTINEL_SKILL_VERSION": manifest.version,
        "SENTINEL_SANDBOX_MODE": manifest.execution.mode,
    }


def _resolve_skill_dir(skill_dir: Path) -> Path:
    if not skill_dir.exists() or not skill_dir.is_dir():
        msg = f"Skill directory does not exist: {skill_dir}"
        raise SkillCrashError(msg)
    return skill_dir.resolve()


class SandboxedSkillRunner:
    """Executes security skills inside an isolated subprocess under AgentTrust governance."""

    def __init__(
        self,
        *,
        trust_engine: TrustEngine | None = None,
        evidence_store: EvidenceStore | None = None,
        scanner: SkillStaticScanner | None = None,
        python_executable: str | None = None,
        max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
        enforce_static_scan: bool = True,
    ) -> None:
        if max_input_bytes <= 0:
            msg = "max_input_bytes must be positive"
            raise ValueError(msg)
        self._trust_engine = trust_engine
        self._evidence_store = evidence_store
        self._scanner = scanner or SkillStaticScanner()
        self._python_executable = python_executable or sys.executable
        self._max_input_bytes = max_input_bytes
        self._enforce_static_scan = enforce_static_scan

    async def execute(
        self,
        *,
        manifest: SkillManifest,
        skill_dir: Path,
        inputs: Mapping[str, Any],
        trust_decision: TrustDecision,
        action: ProposedAction,
        task_id: str = "skill-task",
        trace_id: str = "unknown",
        timeout_override_seconds: float | None = None,
    ) -> SkillExecutionResult:
        """Authorize, validate, and execute a security skill inside an isolated subprocess."""
        # 1. Mandatory AgentTrust authorization gate
        if not trust_decision.is_authorized or trust_decision.grant is None:
            msg = (
                f"Skill '{manifest.name}' execution denied: TrustDecision outcome is "
                f"'{trust_decision.outcome}' without a valid ExecutionGrant"
            )
            raise SkillAuthorizationError(msg)

        grant = trust_decision.grant
        allowed_tool_ids = set(manifest.permissions) | {manifest.name}
        if trust_decision.tool_id not in allowed_tool_ids or action.tool_id not in allowed_tool_ids:
            msg = (
                f"TrustDecision tool_id '{trust_decision.tool_id}' does not match "
                f"skill '{manifest.name}' declared permissions {manifest.permissions}"
            )
            raise SkillAuthorizationError(msg)

        if action.mode != manifest.execution.mode:
            msg = (
                f"Mode escalation blocked: action.mode='{action.mode}' does not match "
                f"skill '{manifest.name}' manifest execution.mode='{manifest.execution.mode}'"
            )
            raise SkillPermissionEscalationError(msg)

        resolved_skill_dir = await asyncio.to_thread(_resolve_skill_dir, skill_dir)

        # 2. Pre-flight static AST security scan before spawning worker
        if self._enforce_static_scan:
            scan_report = await asyncio.to_thread(
                self._scanner.scan_package, resolved_skill_dir, manifest=manifest
            )
            if not scan_report.passed:
                summary = "; ".join(
                    f"{v.file_path}:{v.line} [{v.rule_id}] {v.message}"
                    for v in scan_report.violations[:3]
                )
                msg = f"Skill '{manifest.name}' failed static security scan: {summary}"
                raise SkillPermissionEscalationError(msg)

        # 3. Validate inputs against manifest schema and size cap
        validated_inputs = validate_skill_inputs(manifest, inputs)

        effective_timeout = float(manifest.execution.timeout_seconds)
        if timeout_override_seconds is not None:
            if timeout_override_seconds <= 0:
                msg = "timeout_override_seconds must be positive"
                raise ValueError(msg)
            effective_timeout = min(effective_timeout, float(timeout_override_seconds))

        # 4. Consume single-use ExecutionGrant when TrustEngine is wired
        if self._trust_engine is not None:
            try:
                await self._trust_engine.verify_and_consume_grant(
                    grant,
                    action,
                    trace_id=trace_id,
                )
            except GrantVerificationError as exc:
                msg = f"Skill '{manifest.name}' ExecutionGrant verification failed: {exc}"
                raise SkillAuthorizationError(msg) from exc

        # 5. Prepare bounded stdin payload and launch isolated subprocess worker
        request_payload = {
            "skill_dir": str(resolved_skill_dir),
            "entrypoint": manifest.entrypoint,
            "inputs": validated_inputs,
            "context": {
                "investigation_id": str(action.investigation_id),
                "agent_id": grant.agent_id,
                "task_id": task_id,
                "trace_id": trace_id,
                "execution_mode": manifest.execution.mode,
                "granted_permissions": list(manifest.permissions),
            },
            "execution_mode": manifest.execution.mode,
            "max_memory_mb": manifest.execution.max_memory_mb,
            "timeout_seconds": int(max(1, effective_timeout)),
        }
        stdin_bytes = json.dumps(request_payload, separators=(",", ":")).encode("utf-8")
        if len(stdin_bytes) > self._max_input_bytes:
            msg = (
                f"Skill '{manifest.name}' input payload ({len(stdin_bytes)} bytes) exceeds "
                f"limit ({self._max_input_bytes} bytes)"
            )
            raise SkillPayloadLimitError(msg)

        start = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="sentinel-skill-") as tmp_dir:
            scrubbed_env = build_scrubbed_environment(manifest, temp_dir=tmp_dir)
            proc = await asyncio.create_subprocess_exec(
                self._python_executable,
                "-I",
                "-c",
                _WORKER_BOOTSTRAP,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=tmp_dir,
                env=scrubbed_env,
            )

            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(stdin_bytes),
                    timeout=effective_timeout,
                )
            except TimeoutError as exc:
                proc.kill()
                await proc.wait()
                msg = (
                    f"Skill '{manifest.name}' exceeded wall-clock timeout "
                    f"({effective_timeout:.2f}s) and was killed"
                )
                raise SkillTimeoutError(msg) from exc

        duration_ms = round((time.perf_counter() - start) * 1000.0, 3)

        # 6. Enforce output payload size limit
        if len(stdout_bytes) > manifest.execution.max_output_bytes:
            msg = (
                f"Skill '{manifest.name}' stdout ({len(stdout_bytes)} bytes) exceeds "
                f"manifest max_output_bytes ({manifest.execution.max_output_bytes})"
            )
            raise SkillPayloadLimitError(msg)

        stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()[:2048]
        if proc.returncode == 77 or "SANDBOX_ESCALATION_BLOCKED" in stderr_text:
            msg = f"Skill '{manifest.name}' blocked by sandbox runtime policy: {stderr_text}"
            raise SkillPermissionEscalationError(msg)

        if proc.returncode != 0:
            msg = (
                f"Skill '{manifest.name}' crashed in sandbox (exit={proc.returncode}): "
                f"{stderr_text or 'no stderr output'}"
            )
            raise SkillCrashError(msg)

        # 7. Parse and validate output JSON against manifest contract
        try:
            envelope = json.loads(stdout_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            msg = f"Skill '{manifest.name}' produced invalid JSON output"
            raise SkillOutputValidationError(msg) from exc

        if not isinstance(envelope, dict) or envelope.get("ok") is not True:
            msg = f"Skill '{manifest.name}' returned malformed sandbox envelope"
            raise SkillOutputValidationError(msg)

        validated_output = validate_skill_output(manifest, envelope.get("result"))

        # 8. Optional content-addressed EvidenceStore archival
        evidence_digest: str | None = None
        if self._evidence_store is not None:
            record = self._evidence_store.put(
                json.dumps(validated_output, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                ),
                investigation_id=action.investigation_id,
                source_tool=f"skill:{manifest.name}@{manifest.version}",
                collected_by=grant.agent_id,
                content_type="application/json",
            )
            evidence_digest = record.digest

        return SkillExecutionResult(
            skill_name=manifest.name,
            skill_version=manifest.version,
            grant_id=grant.grant_id,
            output=validated_output,
            output_byte_size=len(stdout_bytes),
            evidence_digest=evidence_digest,
            duration_ms=duration_ms,
        )
