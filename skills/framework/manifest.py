"""Strict SkillManifest v1 schema, SemVer dependency validation, and safe YAML/JSON loading.

Architectural invariants:
- Skills MUST declare non-empty permissions and may NEVER declare prohibited actions.
- `privileged_write` skills cannot be classified as `low` risk and MUST require approval.
- Manifest loading uses `yaml.safe_load` exclusively (never unsafe YAML constructors).
- Skills cannot mutate their frozen `SkillManifest` or self-escalate permissions at runtime.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.actions import ActionMode
from security.risk_engine.prohibited import is_prohibited_tool, normalize_tool_id

SkillCategory = Literal[
    "threat_intelligence",
    "network_security",
    "endpoint_security",
    "identity_security",
    "investigation",
    "response",
]
SkillInputType = Literal["string", "integer", "number", "boolean", "array", "object"]
SkillRiskLevel = Literal["low", "medium", "high", "critical"]

_SKILL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_PERMISSION_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
_ENTRYPOINT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.]*:[a-zA-Z_][a-zA-Z0-9_]*$")
_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_DURATION_SECONDS_RE = re.compile(r"^(\d+)s$")
_CONSTRAINT_TOKEN_RE = re.compile(r"^(>=|<=|==|!=|>|<|\^)\s*(\d+\.\d+\.\d+)$")


@dataclass(frozen=True, order=True)
class SemVer:
    """Strict semantic version (`MAJOR.MINOR.PATCH`) supporting constraint evaluation."""

    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, raw: str) -> SemVer:
        """Parse a strict `MAJOR.MINOR.PATCH` string into `SemVer`."""
        cleaned = raw.strip()
        match = _SEMVER_RE.match(cleaned)
        if match is None:
            msg = f"Invalid SemVer version (expected MAJOR.MINOR.PATCH): {raw!r}"
            raise ValueError(msg)
        return cls(int(match.group(1)), int(match.group(2)), int(match.group(3)))

    def satisfies(self, constraint: str) -> bool:
        """Evaluate comma-separated SemVer constraints (`>=`, `<=`, `>`, `<`, `==`, `!=`, `^`)."""
        parts = [p.strip() for p in constraint.split(",") if p.strip()]
        if not parts:
            msg = f"Empty version constraint: {constraint!r}"
            raise ValueError(msg)

        for token in parts:
            match = _CONSTRAINT_TOKEN_RE.match(token)
            if match is None:
                msg = f"Unsupported SemVer constraint token: {token!r}"
                raise ValueError(msg)
            op, target_str = match.group(1), match.group(2)
            target = SemVer.parse(target_str)

            if op == ">=" and not (self >= target):
                return False
            if op == "<=" and not (self <= target):
                return False
            if op == ">" and not (self > target):
                return False
            if op == "<" and not (self < target):
                return False
            if op == "==" and not (self == target):
                return False
            if op == "!=" and not (self != target):
                return False
            if op == "^":
                if self < target:
                    return False
                upper = (
                    SemVer(target.major + 1, 0, 0)
                    if target.major > 0
                    else (
                        SemVer(0, target.minor + 1, 0)
                        if target.minor > 0
                        else SemVer(0, 0, target.patch + 1)
                    )
                )
                if self >= upper:
                    return False
        return True

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


class SkillInputSpec(BaseModel):
    """Typed input field declared in a skill manifest."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    type: SkillInputType = "string"
    required: bool = True
    description: str = Field(default="", max_length=512)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _IDENT_RE.match(cleaned):
            msg = f"Invalid skill input name: {value!r}"
            raise ValueError(msg)
        return cleaned


class SkillDependencySpec(BaseModel):
    """Dependency on another registered security skill with a SemVer constraint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    version: str

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SKILL_NAME_RE.match(cleaned):
            msg = f"Invalid dependency skill name: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("version")
    @classmethod
    def _validate_constraint(cls, value: str) -> str:
        cleaned = value.strip()
        # Validate syntax using a probe version
        SemVer(0, 0, 0).satisfies(cleaned)
        return cleaned


class SkillDependencies(BaseModel):
    """Platform and sibling-skill compatibility requirements."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    platform_min: str = "0.1.0"
    skills: tuple[SkillDependencySpec, ...] = ()

    @field_validator("platform_min")
    @classmethod
    def _validate_platform_min(cls, value: str) -> str:
        SemVer.parse(value)
        return value.strip()


class SkillExecutionSpec(BaseModel):
    """Execution mode and strict sandbox resource bounds."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: ActionMode = "read_only"
    timeout_seconds: int = Field(default=30, ge=1, le=120)
    max_memory_mb: int = Field(default=256, ge=32, le=512)
    max_output_bytes: int = Field(default=262_144, ge=1024, le=1_048_576)

    @model_validator(mode="before")
    @classmethod
    def _normalize_shorthand_timeout(cls, raw: Any) -> Any:
        if not isinstance(raw, Mapping):
            return raw
        data = dict(raw)
        if "timeout" in data and "timeout_seconds" not in data:
            raw_timeout = data.pop("timeout")
            if isinstance(raw_timeout, int):
                data["timeout_seconds"] = raw_timeout
            elif isinstance(raw_timeout, str):
                match = _DURATION_SECONDS_RE.match(raw_timeout.strip().lower())
                if match is None:
                    msg = f"Invalid timeout string (expected '<N>s'): {raw_timeout!r}"
                    raise ValueError(msg)
                data["timeout_seconds"] = int(match.group(1))
            else:
                msg = f"Unsupported timeout value: {raw_timeout!r}"
                raise ValueError(msg)
        return data


class SkillSecuritySpec(BaseModel):
    """Risk classification and approval gate metadata declared by a skill."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    risk_level: SkillRiskLevel = "low"
    requires_approval: bool = False


class SkillEvaluationSpec(BaseModel):
    """Mandatory automated test suite contract for install-time verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    required: bool = True
    test_suite: str = Field(min_length=1, max_length=256)

    @field_validator("test_suite")
    @classmethod
    def _validate_test_suite(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or cleaned.startswith(("/", "\\")) or ".." in cleaned.split("/"):
            msg = f"Unsafe or blank evaluation test_suite path: {value!r}"
            raise ValueError(msg)
        return cleaned


class SkillManifest(BaseModel):
    """Canonical immutable TP-SentinelOS Security Skill manifest (v1.0)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "1.0"
    name: str
    version: str
    category: SkillCategory
    description: str = Field(min_length=1, max_length=2048)
    entrypoint: str = "handler:run"
    dependencies: SkillDependencies = Field(default_factory=SkillDependencies)
    inputs: tuple[SkillInputSpec, ...] = ()
    outputs: tuple[str, ...] = Field(min_length=1)
    permissions: tuple[str, ...] = Field(min_length=1)
    execution: SkillExecutionSpec = Field(default_factory=SkillExecutionSpec)
    security: SkillSecuritySpec = Field(default_factory=SkillSecuritySpec)
    evaluation: SkillEvaluationSpec

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned != "1.0":
            msg = f"Unsupported SkillManifest schema_version: {value!r} (expected '1.0')"
            raise ValueError(msg)
        return cleaned

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SKILL_NAME_RE.match(cleaned):
            msg = f"Invalid skill name (expected snake_case): {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        SemVer.parse(value)
        return value.strip()

    @field_validator("description")
    @classmethod
    def _non_blank_description(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            msg = "Skill description cannot be blank"
            raise ValueError(msg)
        return cleaned

    @field_validator("entrypoint")
    @classmethod
    def _validate_entrypoint(cls, value: str) -> str:
        cleaned = value.strip()
        if not _ENTRYPOINT_RE.match(cleaned):
            msg = f"Invalid entrypoint (expected 'module:callable'): {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("inputs", mode="before")
    @classmethod
    def _coerce_shorthand_inputs(cls, raw: Any) -> Any:
        if not isinstance(raw, (list, tuple)):
            return raw
        normalized: list[Any] = []
        for item in raw:
            if isinstance(item, str):
                normalized.append({"name": item, "type": "string", "required": True})
            else:
                normalized.append(item)
        return normalized

    @field_validator("outputs")
    @classmethod
    def _validate_outputs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        seen: set[str] = set()
        cleaned_list: list[str] = []
        for item in values:
            cleaned = item.strip()
            if not _IDENT_RE.match(cleaned):
                msg = f"Invalid skill output identifier: {item!r}"
                raise ValueError(msg)
            if cleaned in seen:
                msg = f"Duplicate skill output field: {cleaned!r}"
                raise ValueError(msg)
            seen.add(cleaned)
            cleaned_list.append(cleaned)
        return tuple(cleaned_list)

    @field_validator("permissions")
    @classmethod
    def _validate_permissions(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        seen: set[str] = set()
        cleaned_list: list[str] = []
        for perm in values:
            normalized = normalize_tool_id(perm)
            if not _PERMISSION_RE.match(normalized):
                msg = f"Invalid permission format (expected dotted scope): {perm!r}"
                raise ValueError(msg)
            if is_prohibited_tool(normalized):
                msg = (
                    f"Skill manifest cannot declare prohibited permission {normalized!r}"
                )
                raise ValueError(msg)
            if normalized in seen:
                msg = f"Duplicate skill permission declaration: {normalized!r}"
                raise ValueError(msg)
            seen.add(normalized)
            cleaned_list.append(normalized)
        return tuple(cleaned_list)

    @model_validator(mode="after")
    def _enforce_security_invariants(self) -> SkillManifest:
        input_names = [inp.name for inp in self.inputs]
        if len(input_names) != len(set(input_names)):
            msg = "Duplicate input field names in skill manifest"
            raise ValueError(msg)

        if self.execution.mode == "privileged_write":
            if self.security.risk_level == "low":
                msg = "privileged_write skills cannot declare risk_level='low'"
                raise ValueError(msg)
            if not self.security.requires_approval:
                msg = "privileged_write skills must declare security.requires_approval=True"
                raise ValueError(msg)
        return self


def parse_skill_manifest(
    raw: str | Mapping[str, Any],
    *,
    fmt: Literal["auto", "yaml", "json"] = "auto",
) -> SkillManifest:
    """Parse YAML, JSON, or mapping content into a validated `SkillManifest`."""
    if isinstance(raw, Mapping):
        return SkillManifest.model_validate(dict(raw))

    if fmt == "json":
        parsed = json.loads(raw)
    elif fmt == "yaml":
        parsed = yaml.safe_load(raw)
    else:
        stripped = raw.lstrip()
        if stripped.startswith("{"):
            parsed = json.loads(raw)
        else:
            parsed = yaml.safe_load(raw)

    if not isinstance(parsed, Mapping):
        msg = "Skill manifest document must decode to a key-value mapping"
        raise ValueError(msg)
    return SkillManifest.model_validate(dict(parsed))


def load_skill_manifest(path: Path) -> SkillManifest:
    """Load and validate a `skill.yaml` or `skill.json` manifest file from disk."""
    content = path.read_text(encoding="utf-8")
    fmt: Literal["auto", "yaml", "json"] = (
        "json" if path.suffix.lower() == ".json" else "yaml"
    )
    return parse_skill_manifest(content, fmt=fmt)


def check_dependency_compatibility(
    manifest: SkillManifest,
    *,
    platform_version: str,
    installed_skills: Mapping[str, str] | None = None,
) -> list[str]:
    """Check platform and sibling skill SemVer compatibility; returns list of error reasons."""
    errors: list[str] = []
    current_platform = SemVer.parse(platform_version)
    required_platform = SemVer.parse(manifest.dependencies.platform_min)
    if current_platform < required_platform:
        errors.append(
            f"Skill '{manifest.name}' requires platform >= {required_platform}, "
            f"current is {current_platform}"
        )

    installed = installed_skills or {}
    for dep in manifest.dependencies.skills:
        installed_ver_str = installed.get(dep.name)
        if installed_ver_str is None:
            errors.append(
                f"Missing required dependency skill '{dep.name}' ({dep.version})"
            )
            continue
        installed_ver = SemVer.parse(installed_ver_str)
        if not installed_ver.satisfies(dep.version):
            errors.append(
                f"Dependency skill '{dep.name}' version {installed_ver} "
                f"does not satisfy constraint '{dep.version}'"
            )
    return errors
