"""Static Python AST security scanner preventing skill self-escalation and secret scraping.

Architectural invariant (§5.3):
- Skills MUST NOT be able to grant themselves additional permissions, bypass AgentTrust,
  scrape host environment secrets, execute dynamic code (`eval`/`exec`), or perform
  undeclared network/filesystem mutations in `read_only` mode.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.actions import ActionMode
from skills.framework.manifest import SkillManifest

ScanSeverity = Literal["critical", "high", "medium"]

# Imports unconditionally forbidden in ALL skill implementations
FORBIDDEN_IMPORTS_ALL: tuple[str, ...] = (
    "security.trust_engine",
    "security.policy_engine",
    "security.identity",
    "security.approval",
    "security.audit",
    "security.secrets",
    "execution.tool_executor",
    "core.configuration.settings",
    "core.storage.db",
    "subprocess",
    "ctypes",
    "cffi",
    "pty",
    "multiprocessing",
    "pickle",
    "marshal",
    "shelve",
)

# Additional imports forbidden in `read_only` skills (raw network / destructive filesystem)
FORBIDDEN_IMPORTS_READ_ONLY: tuple[str, ...] = (
    "socket",
    "http.client",
    "urllib.request",
    "httpx",
    "requests",
    "aiohttp",
    "shutil",
    "ftplib",
    "smtplib",
    "paramiko",
)

FORBIDDEN_DYNAMIC_CALLS: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__", "breakpoint"}
)

FORBIDDEN_OS_ATTRS: frozenset[str] = frozenset(
    {
        "environ",
        "environb",
        "getenv",
        "getenvb",
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execv",
        "execve",
        "execvp",
        "spawnl",
        "spawnv",
        "fork",
        "kill",
        "chmod",
        "chown",
        "remove",
        "unlink",
        "rmdir",
    }
)

FORBIDDEN_ESCALATION_CALLS: frozenset[str] = frozenset(
    {
        "grant_permission",
        "add_permission",
        "set_permissions",
        "bypass_trust",
        "bypass_policy",
        "disable_audit",
    }
)

PROTECTED_MANIFEST_ATTRS: frozenset[str] = frozenset(
    {
        "permissions",
        "requires_approval",
        "risk_level",
        "PROHIBITED_ACTIONS",
        "fail_closed",
    }
)

READ_ONLY_FORBIDDEN_PATH_METHODS: frozenset[str] = frozenset(
    {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "rename", "replace", "chmod"}
)


class ScanViolation(BaseModel):
    """Single static security violation discovered by `SkillStaticScanner`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    file_path: str
    line: int = Field(ge=0)
    rule_id: str
    severity: ScanSeverity
    message: str


class SkillScanReport(BaseModel):
    """Aggregated result of statically scanning a skill source file or package directory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    passed: bool
    files_scanned: int = Field(ge=0)
    violations: tuple[ScanViolation, ...] = ()


def _matches_prefix(module_name: str, prefixes: tuple[str, ...]) -> str | None:
    for prefix in prefixes:
        if module_name == prefix or module_name.startswith(f"{prefix}."):
            return prefix
    return None


def _extract_open_mode(call: ast.Call) -> str | None:
    """Return literal mode argument passed to `open(...)`, or None if read-default/unknown."""
    if len(call.args) >= 2 and isinstance(call.args[1], ast.Constant):
        if isinstance(call.args[1].value, str):
            return call.args[1].value
    for kw in call.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
            if isinstance(kw.value.value, str):
                return kw.value.value
    return None


class SkillStaticScanner:
    """AST-based static security scanner enforcing skill sandbox and permission boundaries."""

    def scan_source(
        self,
        source: str,
        *,
        file_path: str = "<skill>",
        execution_mode: ActionMode = "read_only",
    ) -> list[ScanViolation]:
        """Parse and inspect a single Python source string; fails closed on syntax errors."""
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError as exc:
            return [
                ScanViolation(
                    file_path=file_path,
                    line=exc.lineno or 0,
                    rule_id="syntax_error",
                    severity="critical",
                    message=f"Skill Python syntax error (fail-closed): {exc.msg}",
                )
            ]

        violations: list[ScanViolation] = []
        os_aliases: set[str] = {"os"}
        importlib_aliases: set[str] = {"importlib"}

        # First pass: track module aliases (e.g. `import os as _o`)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name == "os":
                        os_aliases.add(bound)
                    if alias.name == "importlib":
                        importlib_aliases.add(bound)

        # Second pass: inspect imports, attributes, calls, and mutations
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self._check_import(
                        alias.name,
                        node.lineno,
                        file_path,
                        execution_mode,
                        violations,
                    )

            elif isinstance(node, ast.ImportFrom):
                base_mod = node.module or ""
                if base_mod:
                    self._check_import(
                        base_mod,
                        node.lineno,
                        file_path,
                        execution_mode,
                        violations,
                    )
                for alias in node.names:
                    full_name = f"{base_mod}.{alias.name}" if base_mod else alias.name
                    self._check_import(
                        full_name,
                        node.lineno,
                        file_path,
                        execution_mode,
                        violations,
                    )
                    if base_mod == "os" and alias.name in FORBIDDEN_OS_ATTRS:
                        violations.append(
                            ScanViolation(
                                file_path=file_path,
                                line=node.lineno,
                                rule_id="forbidden_os_env_or_exec",
                                severity="critical",
                                message=(
                                    f"Direct import of 'os.{alias.name}' is forbidden in skills"
                                ),
                            )
                        )
                    if base_mod == "importlib" and alias.name == "import_module":
                        violations.append(
                            ScanViolation(
                                file_path=file_path,
                                line=node.lineno,
                                rule_id="dynamic_import_forbidden",
                                severity="critical",
                                message="Dynamic 'importlib.import_module' is forbidden in skills",
                            )
                        )

            elif isinstance(node, ast.Attribute):
                # Detect `os.environ`, `os.getenv`, `os.system`, etc.
                if (
                    isinstance(node.value, ast.Name)
                    and node.value.id in os_aliases
                    and node.attr in FORBIDDEN_OS_ATTRS
                ):
                    violations.append(
                        ScanViolation(
                            file_path=file_path,
                            line=node.lineno,
                            rule_id="forbidden_os_env_or_exec",
                            severity="critical",
                            message=(
                                f"Access to '{node.value.id}.{node.attr}' is forbidden "
                                "in skills (host secret scraping / process execution)"
                            ),
                        )
                    )

            elif isinstance(node, ast.Call):
                self._check_call(
                    node,
                    file_path,
                    execution_mode,
                    importlib_aliases,
                    violations,
                )

        violations.sort(key=lambda v: (v.file_path, v.line, v.rule_id))
        return violations

    def _check_import(
        self,
        module_name: str,
        line: int,
        file_path: str,
        execution_mode: ActionMode,
        violations: list[ScanViolation],
    ) -> None:
        matched_all = _matches_prefix(module_name, FORBIDDEN_IMPORTS_ALL)
        if matched_all is not None:
            violations.append(
                ScanViolation(
                    file_path=file_path,
                    line=line,
                    rule_id="forbidden_import",
                    severity="critical",
                    message=(
                        f"Import '{module_name}' violates skill isolation "
                        f"(forbidden: {matched_all})"
                    ),
                )
            )
            return

        if execution_mode == "read_only":
            matched_ro = _matches_prefix(module_name, FORBIDDEN_IMPORTS_READ_ONLY)
            if matched_ro is not None:
                violations.append(
                    ScanViolation(
                        file_path=file_path,
                        line=line,
                        rule_id="undeclared_network_or_fs_import",
                        severity="high",
                        message=(
                            f"Read-only skill cannot import '{module_name}' "
                            f"(forbidden in read_only mode: {matched_ro})"
                        ),
                    )
                )

    def _check_call(
        self,
        node: ast.Call,
        file_path: str,
        execution_mode: ActionMode,
        importlib_aliases: set[str],
        violations: list[ScanViolation],
    ) -> None:
        func = node.func

        if isinstance(func, ast.Name):
            if func.id in FORBIDDEN_DYNAMIC_CALLS:
                violations.append(
                    ScanViolation(
                        file_path=file_path,
                        line=node.lineno,
                        rule_id="dynamic_code_execution",
                        severity="critical",
                        message=f"Dynamic execution primitive '{func.id}()' is forbidden in skills",
                    )
                )
            elif func.id in FORBIDDEN_ESCALATION_CALLS:
                violations.append(
                    ScanViolation(
                        file_path=file_path,
                        line=node.lineno,
                        rule_id="permission_self_escalation",
                        severity="critical",
                        message=(
                            f"Call to '{func.id}()' attempts forbidden permission self-escalation"
                        ),
                    )
                )
            elif func.id == "setattr" and len(node.args) >= 2:
                attr_arg = node.args[1]
                if (
                    isinstance(attr_arg, ast.Constant)
                    and isinstance(attr_arg.value, str)
                    and attr_arg.value in PROTECTED_MANIFEST_ATTRS
                ):
                    violations.append(
                        ScanViolation(
                            file_path=file_path,
                            line=node.lineno,
                            rule_id="permission_self_escalation",
                            severity="critical",
                            message=(
                                f"Mutating protected attribute '{attr_arg.value}' via setattr() "
                                "is forbidden"
                            ),
                        )
                    )
            elif func.id == "open" and execution_mode == "read_only":
                mode = _extract_open_mode(node)
                if mode is not None and any(ch in mode for ch in ("w", "a", "x", "+")):
                    violations.append(
                        ScanViolation(
                            file_path=file_path,
                            line=node.lineno,
                            rule_id="read_only_filesystem_write",
                            severity="high",
                            message=(
                                f"Read-only skill cannot call open() with write mode {mode!r}"
                            ),
                        )
                    )

        elif isinstance(func, ast.Attribute):
            if (
                isinstance(func.value, ast.Name)
                and func.value.id in importlib_aliases
                and func.attr == "import_module"
            ):
                violations.append(
                    ScanViolation(
                        file_path=file_path,
                        line=node.lineno,
                        rule_id="dynamic_import_forbidden",
                        severity="critical",
                        message="Dynamic 'importlib.import_module()' is forbidden in skills",
                    )
                )
            elif func.attr in FORBIDDEN_ESCALATION_CALLS:
                violations.append(
                    ScanViolation(
                        file_path=file_path,
                        line=node.lineno,
                        rule_id="permission_self_escalation",
                        severity="critical",
                        message=(
                            f"Method '.{func.attr}()' attempts forbidden permission self-escalation"
                        ),
                    )
                )
            elif (
                execution_mode == "read_only"
                and func.attr in READ_ONLY_FORBIDDEN_PATH_METHODS
            ):
                violations.append(
                    ScanViolation(
                        file_path=file_path,
                        line=node.lineno,
                        rule_id="read_only_filesystem_write",
                        severity="high",
                        message=(
                            f"Read-only skill cannot invoke filesystem mutator '.{func.attr}()'"
                        ),
                    )
                )

    def scan_package(
        self,
        skill_dir: Path,
        *,
        manifest: SkillManifest | None = None,
    ) -> SkillScanReport:
        """Scan every `.py` file inside `skill_dir` using the manifest's execution mode."""
        mode: ActionMode = manifest.execution.mode if manifest is not None else "read_only"
        py_files = [
            p
            for p in sorted(skill_dir.rglob("*.py"))
            if "__pycache__" not in p.relative_to(skill_dir).parts
        ]
        all_violations: list[ScanViolation] = []
        for py_file in py_files:
            rel = py_file.relative_to(skill_dir).as_posix()
            all_violations.extend(
                self.scan_source(
                    py_file.read_text(encoding="utf-8"),
                    file_path=rel,
                    execution_mode=mode,
                )
            )
        return SkillScanReport(
            passed=len(all_violations) == 0,
            files_scanned=len(py_files),
            violations=tuple(all_violations),
        )
