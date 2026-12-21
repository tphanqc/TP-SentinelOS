"""AST-based architecture boundary tests enforcing TP-SentinelOS plane isolation.

Enforced invariants:
1. Security Governance Plane (`security/`) must remain strictly independent of
   `agents/`, `ui/`, `core.models`, `core.orchestration`, `skills/`, `simulation/`,
   and `learning/`.
2. Agents (`agents/`) must never bypass AgentTrust by directly importing
   `execution.tool_executor`, `security.secrets`, or `security.approval.nonce_store`.
3. Skill implementations (`skills/` outside `skills/framework/`) must never import
   internal `security/` governance or secret modules.
4. Any privileged execution entrypoint (`execute`, `invoke`, `run`) defined under
   `execution/tool_executor/` must explicitly require a typed `TrustDecision` or
   `ExecutionGrant` authorization parameter in its signature.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SECURITY_FORBIDDEN_IMPORTS: tuple[str, ...] = (
    "agents",
    "ui",
    "core.models",
    "core.orchestration",
    "skills",
    "simulation",
    "learning",
)

AGENTS_FORBIDDEN_IMPORTS: tuple[str, ...] = (
    "execution.tool_executor",
    "security.secrets",
    "security.approval.nonce_store",
)

SKILL_IMPL_FORBIDDEN_IMPORTS: tuple[str, ...] = (
    "security.trust_engine",
    "security.policy_engine",
    "security.identity",
    "security.approval",
    "security.secrets",
)

REQUIRED_AUTH_PARAM_NAMES: frozenset[str] = frozenset(
    {"grant", "execution_grant", "trust_decision", "decision"}
)
REQUIRED_AUTH_ANNOTATION_TOKENS: tuple[str, ...] = (
    "ExecutionGrant",
    "TrustDecision",
    "SignedTrustDecision",
)
EXECUTOR_ENTRYPOINT_NAMES: frozenset[str] = frozenset({"execute", "invoke", "run"})


def _extract_imported_modules(tree: ast.AST) -> set[str]:
    """Return all statically and dynamically referenced module names in an AST."""
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module)
                for alias in node.names:
                    imported.add(f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Call):
            if _is_dynamic_import_call(node) and node.args:
                first_arg = node.args[0]
                if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                    imported.add(first_arg.value)
    return imported


def _is_dynamic_import_call(node: ast.Call) -> bool:
    """Return True for `importlib.import_module(...)` or `__import__(...)` calls."""
    func = node.func
    if isinstance(func, ast.Name) and func.id == "__import__":
        return True
    if isinstance(func, ast.Attribute) and func.attr == "import_module":
        return True
    return False


def _matches_forbidden(module_name: str, forbidden_prefixes: tuple[str, ...]) -> str | None:
    """Return the matched forbidden prefix if `module_name` violates isolation."""
    for prefix in forbidden_prefixes:
        if module_name == prefix or module_name.startswith(f"{prefix}."):
            return prefix
    return None


def find_import_violations(source: str, forbidden_prefixes: tuple[str, ...]) -> list[str]:
    """Inspect Python source text and return sorted forbidden import descriptions."""
    tree = ast.parse(source)
    violations: list[str] = []
    for mod in sorted(_extract_imported_modules(tree)):
        matched = _matches_forbidden(mod, forbidden_prefixes)
        if matched is not None:
            violations.append(f"{mod} (forbidden: {matched})")
    return violations


def find_unguarded_executor_entrypoints(source: str) -> list[str]:
    """Inspect a tool_executor module and return entrypoints lacking a Trust/Grant token."""
    tree = ast.parse(source)
    unguarded: list[str] = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name not in EXECUTOR_ENTRYPOINT_NAMES:
            continue

        all_args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        has_valid_auth_param = False
        for arg in all_args:
            if arg.arg in {"self", "cls"}:
                continue
            annotation_text = ast.unparse(arg.annotation) if arg.annotation is not None else ""
            has_type_token = any(
                token in annotation_text for token in REQUIRED_AUTH_ANNOTATION_TOKENS
            )
            if arg.arg in REQUIRED_AUTH_PARAM_NAMES and has_type_token:
                has_valid_auth_param = True
                break

        if not has_valid_auth_param:
            unguarded.append(f"{node.name} (line {node.lineno})")

    return unguarded


def _iter_python_files(directory: Path, *, exclude_dirs: tuple[str, ...] = ()) -> list[Path]:
    """Return sorted `.py` files under `directory`, skipping excluded subdirectories."""
    if not directory.exists():
        return []
    files: list[Path] = []
    for path in sorted(directory.rglob("*.py")):
        rel_parts = path.relative_to(directory).parts
        if any(part in exclude_dirs for part in rel_parts):
            continue
        files.append(path)
    return files


@pytest.mark.unit
def test_security_plane_never_imports_orchestration_or_ui(repo_root: Path) -> None:
    """Verify `security/` stays strictly independent of agents, UI, and LLM modules."""
    security_files = _iter_python_files(repo_root / "security")
    assert security_files, "Expected security/ package files to exist"

    all_violations: dict[str, list[str]] = {}
    for py_file in security_files:
        violations = find_import_violations(
            py_file.read_text(encoding="utf-8"),
            SECURITY_FORBIDDEN_IMPORTS,
        )
        if violations:
            all_violations[str(py_file.relative_to(repo_root))] = violations

    assert not all_violations, f"Governance plane isolation violations: {all_violations}"


@pytest.mark.unit
def test_agents_never_import_tool_executor_or_secrets_directly(repo_root: Path) -> None:
    """Verify `agents/` cannot bypass AgentTrust to touch ToolExecutor or SecretsProvider."""
    agent_files = _iter_python_files(repo_root / "agents")
    assert agent_files, "Expected agents/ package files to exist"

    all_violations: dict[str, list[str]] = {}
    for py_file in agent_files:
        violations = find_import_violations(
            py_file.read_text(encoding="utf-8"),
            AGENTS_FORBIDDEN_IMPORTS,
        )
        if violations:
            all_violations[str(py_file.relative_to(repo_root))] = violations

    assert not all_violations, f"Agent boundary violations: {all_violations}"


@pytest.mark.unit
def test_skill_implementations_never_import_security_internals(repo_root: Path) -> None:
    """Verify skill packages cannot import AgentTrust internals to self-escalate."""
    skill_files = _iter_python_files(repo_root / "skills", exclude_dirs=("framework",))
    assert skill_files, "Expected skills/ package files to exist"

    all_violations: dict[str, list[str]] = {}
    for py_file in skill_files:
        violations = find_import_violations(
            py_file.read_text(encoding="utf-8"),
            SKILL_IMPL_FORBIDDEN_IMPORTS,
        )
        if violations:
            all_violations[str(py_file.relative_to(repo_root))] = violations

    assert not all_violations, f"Skill security-boundary violations: {all_violations}"


@pytest.mark.unit
def test_tool_executor_entrypoints_require_signed_trust_token(repo_root: Path) -> None:
    """Verify every execution entrypoint in `execution/tool_executor/` requires a grant/decision."""
    executor_dir = repo_root / "execution" / "tool_executor"
    assert executor_dir.is_dir(), "Expected execution/tool_executor/ directory to exist"

    init_doc = (executor_dir.parent / "__init__.py").read_text(encoding="utf-8")
    assert "ExecutionGrant" in init_doc

    unguarded_by_file: dict[str, list[str]] = {}
    for py_file in _iter_python_files(executor_dir):
        if py_file.name == "__init__.py":
            continue
        unguarded = find_unguarded_executor_entrypoints(py_file.read_text(encoding="utf-8"))
        if unguarded:
            unguarded_by_file[str(py_file.relative_to(repo_root))] = unguarded

    assert not unguarded_by_file, (
        f"ToolExecutor entrypoints missing TrustDecision/ExecutionGrant: {unguarded_by_file}"
    )


@pytest.mark.unit
def test_ast_import_guard_detects_static_and_dynamic_violations() -> None:
    """Self-test ensuring the AST checker catches forbidden static and dynamic imports."""
    bad_security_code = """
import importlib
from agents.supervisor import SupervisorAgent
import ui.console

def sneaky() -> None:
    importlib.import_module("core.models.router")
"""
    violations = find_import_violations(bad_security_code, SECURITY_FORBIDDEN_IMPORTS)
    assert any("agents.supervisor" in v for v in violations)
    assert any("ui.console" in v for v in violations)
    assert any("core.models.router" in v for v in violations)


@pytest.mark.unit
def test_ast_executor_guard_catches_missing_or_untyped_trust_token() -> None:
    """Self-test ensuring unguarded ToolExecutor signatures fail while guarded ones pass."""
    unguarded_code = """
class BrokenExecutor:
    async def execute(self, action: ProposedAction) -> dict:
        return {}
"""
    untyped_code = """
class UntypedExecutor:
    async def execute(self, action: ProposedAction, grant: dict) -> dict:
        return {}
"""
    guarded_code = """
class SafeExecutor:
    async def execute(
        self,
        action: ProposedAction,
        grant: ExecutionGrant,
    ) -> dict:
        return {}

    async def invoke(
        self,
        action: ProposedAction,
        trust_decision: TrustDecision,
    ) -> dict:
        return {}
"""
    assert find_unguarded_executor_entrypoints(unguarded_code) == ["execute (line 3)"]
    assert find_unguarded_executor_entrypoints(untyped_code) == ["execute (line 3)"]
    assert find_unguarded_executor_entrypoints(guarded_code) == []
