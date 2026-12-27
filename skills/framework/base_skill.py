"""BaseSkill contract, input/output validators, and typed sandbox execution exceptions."""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.actions import ActionMode
from skills.framework.manifest import SkillInputType, SkillManifest

_FORBIDDEN_OUTPUT_KEYS: frozenset[str] = frozenset(
    {
        "granted_permissions",
        "execution_grant",
        "bypass_trust",
        "trust_override",
        "escalated_scopes",
    }
)


class SkillExecutionError(RuntimeError):
    """Base error raised when a sandboxed security skill fails during execution."""


class SkillAuthorizationError(PermissionError):
    """Raised when a skill invocation lacks a valid, matching AgentTrust authorization."""


class SkillPermissionEscalationError(PermissionError):
    """Raised when a skill attempts permission escalation, forbidden imports, or RO writes."""


class SkillTimeoutError(SkillExecutionError):
    """Raised when a skill subprocess exceeds its manifest wall-clock timeout and is killed."""


class SkillCrashError(SkillExecutionError):
    """Raised when a skill subprocess exits non-zero or returns malformed output."""


class SkillPayloadLimitError(SkillExecutionError):
    """Raised when skill input or stdout payload exceeds configured byte ceilings."""


class SkillOutputValidationError(SkillExecutionError):
    """Raised when skill output violates declared manifest output fields or types."""


class SkillInvocationContext(BaseModel):
    """Read-only context passed into a skill invocation inside the sandbox."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    agent_id: str = Field(min_length=1, max_length=128)
    task_id: str = Field(min_length=1, max_length=128)
    trace_id: str = Field(default="unknown", min_length=1, max_length=64)
    execution_mode: ActionMode = "read_only"
    granted_permissions: tuple[str, ...] = ()


class SkillExecutionResult(BaseModel):
    """Validated result returned by `SandboxedSkillRunner.execute()`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    skill_name: str
    skill_version: str
    grant_id: UUID
    output: dict[str, Any]
    output_byte_size: int = Field(ge=0)
    evidence_digest: str | None = None
    duration_ms: float = Field(ge=0.0)


def _matches_input_type(value: Any, expected_type: SkillInputType) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(
            float(value)
        )
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def validate_skill_inputs(
    manifest: SkillManifest,
    inputs: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate caller-supplied inputs against `manifest.inputs` declarations."""
    input_dict = dict(inputs)
    if not manifest.inputs:
        return input_dict

    declared = {spec.name: spec for spec in manifest.inputs}
    unknown = sorted(set(input_dict) - set(declared))
    if unknown:
        msg = f"Undeclared input field(s) for skill '{manifest.name}': {', '.join(unknown)}"
        raise ValueError(msg)

    for spec in manifest.inputs:
        if spec.name not in input_dict:
            if spec.required:
                msg = f"Missing required input '{spec.name}' for skill '{manifest.name}'"
                raise ValueError(msg)
            continue
        val = input_dict[spec.name]
        if not _matches_input_type(val, spec.type):
            msg = (
                f"Input '{spec.name}' for skill '{manifest.name}' expected type "
                f"'{spec.type}', got {type(val).__name__}"
            )
            raise ValueError(msg)

    return input_dict


def validate_skill_output(
    manifest: SkillManifest,
    raw_output: Any,
) -> dict[str, Any]:
    """Validate skill output against declared manifest outputs and standard §5.2 types."""
    if not isinstance(raw_output, dict):
        msg = (
            f"Skill '{manifest.name}' must return a JSON object, "
            f"got {type(raw_output).__name__}"
        )
        raise SkillOutputValidationError(msg)

    # Block governance override smuggling in skill outputs
    forbidden_present = sorted(set(raw_output) & _FORBIDDEN_OUTPUT_KEYS)
    if forbidden_present:
        msg = (
            f"Skill '{manifest.name}' output contains forbidden governance override key(s): "
            f"{', '.join(forbidden_present)}"
        )
        raise SkillPermissionEscalationError(msg)

    missing_fields = [field for field in manifest.outputs if field not in raw_output]
    if missing_fields:
        msg = (
            f"Skill '{manifest.name}' output missing declared field(s): "
            f"{', '.join(missing_fields)}"
        )
        raise SkillOutputValidationError(msg)

    # Validate canonical §5.2 fields when present
    if "findings" in raw_output and not isinstance(raw_output["findings"], list):
        msg = f"Skill '{manifest.name}' field 'findings' must be a list"
        raise SkillOutputValidationError(msg)
    if "evidence" in raw_output and not isinstance(raw_output["evidence"], list):
        msg = f"Skill '{manifest.name}' field 'evidence' must be a list"
        raise SkillOutputValidationError(msg)
    if "recommendations" in raw_output and not isinstance(raw_output["recommendations"], list):
        msg = f"Skill '{manifest.name}' field 'recommendations' must be a list"
        raise SkillOutputValidationError(msg)
    if "confidence" in raw_output:
        conf = raw_output["confidence"]
        if (
            isinstance(conf, bool)
            or not isinstance(conf, (int, float))
            or not math.isfinite(float(conf))
            or float(conf) < 0.0
            or float(conf) > 1.0
        ):
            msg = f"Skill '{manifest.name}' field 'confidence' must be a float in [0.0, 1.0]"
            raise SkillOutputValidationError(msg)

    return dict(raw_output)


class BaseSkill(ABC):
    """Abstract base class for Python security skills executed inside the sandbox."""

    @property
    @abstractmethod
    def manifest(self) -> SkillManifest:
        """Return the immutable `SkillManifest` describing this skill."""

    @abstractmethod
    def execute(
        self,
        inputs: dict[str, Any],
        context: SkillInvocationContext | None = None,
    ) -> dict[str, Any]:
        """Run the skill logic and return a dict matching `manifest.outputs`."""

    def run(
        self,
        inputs: dict[str, Any],
        context: SkillInvocationContext | None = None,
    ) -> dict[str, Any]:
        """Validated execution wrapper matching the `handler:run` entrypoint convention."""
        validated_inputs = validate_skill_inputs(self.manifest, inputs)
        raw_output = self.execute(validated_inputs, context)
        return validate_skill_output(self.manifest, raw_output)
