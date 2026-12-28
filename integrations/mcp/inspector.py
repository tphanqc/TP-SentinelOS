"""Outbound MCP argument validator checking JSON Schema, traversal, injection, and SSRF."""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Mapping
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from integrations.mcp.registry import MCPToolDescriptor

InspectorSeverity = Literal["critical", "high", "medium"]

_MAX_NESTING_DEPTH = 10

_FORBIDDEN_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "bypass_trust",
        "bypass_policy",
        "skip_approval",
        "disable_audit",
        "override_denylist",
        "grant_permission",
        "execution_grant",
        "trust_override",
        "agent_token",
        "vault_token",
        "sudo",
        "impersonate",
        "admin_override",
    }
)

_PATH_TRAVERSAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)"),
    re.compile(r"(?i)%2e%2e(?:%2f|%5c|/|\\)"),
    re.compile(r"(?i)(?:/etc/(?:passwd|shadow|sudoers)|/proc/self|c:\\windows\\system32)"),
    re.compile(r"\x00"),
)

_COMMAND_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\$\([^)]+\)"),
    re.compile(r"`[^`]+`"),
    re.compile(
        r"(?:;|\|\||&&|\|)\s*(?:sh|bash|zsh|cmd|powershell|curl|wget|nc|rm|cat|python)\b",
        re.IGNORECASE,
    ),
    re.compile(r";\s*rm\s+-rf\b", re.IGNORECASE),
)

_SQL_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)'\s*or\s*'1'\s*=\s*'1"),
    re.compile(r"(?i)\bunion\s+(?:all\s+)?select\b"),
    re.compile(r"(?i);\s*(?:drop|delete|truncate|alter)\s+table\b"),
    re.compile(r"(?i)(?:'|\")\s*;\s*--"),
)

_SSRF_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata.goog",
        "fd00:ec2::254",
    }
)
_FORBIDDEN_URL_SCHEMES: frozenset[str] = frozenset({"file", "gopher", "dict", "ldap", "ldaps"})
_NETWORK_TARGET_KEY_HINTS: tuple[str, ...] = (
    "target",
    "ip",
    "cidr",
    "subnet",
    "host",
    "destination",
    "source",
)
_WILDCARD_NETWORK_VALUES: frozenset[str] = frozenset({"*", "0.0.0.0/0", "::/0"})


class MCPArgumentViolationError(PermissionError):
    """Raised when outbound MCP arguments violate schema or security inspection rules."""

    def __init__(self, message: str, *, violations: tuple[ArgumentViolation, ...]) -> None:
        super().__init__(message)
        self.violations = violations


class ArgumentViolation(BaseModel):
    """Single schema or security violation identified on an outbound MCP argument."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field_path: str
    rule_id: str
    severity: InspectorSeverity
    message: str


class OutboundInspectionResult(BaseModel):
    """Result of validating outbound MCP tool arguments prior to transport dispatch."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed: bool
    sanitized_arguments: dict[str, Any] = Field(default_factory=dict)
    violations: tuple[ArgumentViolation, ...] = ()


def _check_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(float(value))
        )
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "null":
        return value is None
    return True


def _is_ssrf_value(text: str) -> bool:
    lowered = text.strip().lower()
    for blocked in _SSRF_HOSTS:
        if blocked in lowered:
            return True

    if "://" in lowered:
        parsed = urlparse(lowered)
        if parsed.scheme in _FORBIDDEN_URL_SCHEMES:
            return True
        host = (parsed.hostname or "").strip("[]")
        if host in _SSRF_HOSTS:
            return True
        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_link_local:
                return True
        except ValueError:
            pass
    else:
        try:
            ip_obj = ipaddress.ip_address(lowered)
            if ip_obj.is_link_local:
                return True
        except ValueError:
            pass
    return False


class MCPArgumentInspector:
    """Validates outbound MCP tool arguments against pinned JSON Schema and attack patterns."""

    def __init__(
        self,
        *,
        strict_additional_properties: bool = True,
        block_wildcard_targets: bool = True,
        max_string_length: int = 16_384,
    ) -> None:
        self._strict_additional_properties = strict_additional_properties
        self._block_wildcard_targets = block_wildcard_targets
        self._max_string_length = max_string_length

    def inspect(
        self,
        descriptor: MCPToolDescriptor,
        arguments: Mapping[str, Any],
        *,
        raise_on_violation: bool = False,
    ) -> OutboundInspectionResult:
        """Validate `arguments` against `descriptor.input_schema` and security filters."""
        arg_dict = dict(arguments)
        violations: list[ArgumentViolation] = []

        self._validate_against_schema(
            value=arg_dict,
            schema=descriptor.input_schema,
            path="$",
            depth=0,
            violations=violations,
        )
        self._scan_security_rules(
            value=arg_dict,
            path="$",
            key_name="",
            depth=0,
            violations=violations,
        )

        allowed = len(violations) == 0
        result = OutboundInspectionResult(
            allowed=allowed,
            sanitized_arguments=arg_dict if allowed else {},
            violations=tuple(violations),
        )
        if not allowed and raise_on_violation:
            summary = "; ".join(
                f"{v.field_path} [{v.rule_id}]: {v.message}" for v in violations[:3]
            )
            msg = f"Outbound MCP arguments for '{descriptor.name}' rejected: {summary}"
            raise MCPArgumentViolationError(msg, violations=tuple(violations))
        return result

    def _validate_against_schema(
        self,
        *,
        value: Any,
        schema: Mapping[str, Any],
        path: str,
        depth: int,
        violations: list[ArgumentViolation],
    ) -> None:
        if depth > _MAX_NESTING_DEPTH:
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="max_nesting_exceeded",
                    severity="high",
                    message=f"Argument nesting depth exceeds {_MAX_NESTING_DEPTH}",
                )
            )
            return

        expected_type = schema.get("type")
        if isinstance(expected_type, str) and not _check_json_type(value, expected_type):
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="schema_type_mismatch",
                    severity="medium",
                    message=f"Expected JSON type '{expected_type}', got {type(value).__name__}",
                )
            )
            return

        if "enum" in schema and isinstance(schema["enum"], list):
            if value not in schema["enum"]:
                violations.append(
                    ArgumentViolation(
                        field_path=path,
                        rule_id="schema_enum_violation",
                        severity="medium",
                        message=f"Value {value!r} not in allowed enum {schema['enum']!r}",
                    )
                )

        if isinstance(value, str):
            min_len = schema.get("minLength")
            max_len = schema.get("maxLength")
            if isinstance(min_len, int) and len(value) < min_len:
                violations.append(
                    ArgumentViolation(
                        field_path=path,
                        rule_id="schema_min_length",
                        severity="medium",
                        message=f"String length {len(value)} < minLength {min_len}",
                    )
                )
            if isinstance(max_len, int) and len(value) > max_len:
                violations.append(
                    ArgumentViolation(
                        field_path=path,
                        rule_id="schema_max_length",
                        severity="medium",
                        message=f"String length {len(value)} > maxLength {max_len}",
                    )
                )
            pattern = schema.get("pattern")
            if isinstance(pattern, str) and re.search(pattern, value) is None:
                violations.append(
                    ArgumentViolation(
                        field_path=path,
                        rule_id="schema_pattern_mismatch",
                        severity="medium",
                        message=f"String does not match schema pattern {pattern!r}",
                    )
                )

        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            minimum = schema.get("minimum")
            maximum = schema.get("maximum")
            if isinstance(minimum, (int, float)) and value < minimum:
                violations.append(
                    ArgumentViolation(
                        field_path=path,
                        rule_id="schema_minimum",
                        severity="medium",
                        message=f"Numeric value {value} < minimum {minimum}",
                    )
                )
            if isinstance(maximum, (int, float)) and value > maximum:
                violations.append(
                    ArgumentViolation(
                        field_path=path,
                        rule_id="schema_maximum",
                        severity="medium",
                        message=f"Numeric value {value} > maximum {maximum}",
                    )
                )

        elif isinstance(value, dict):
            properties = schema.get("properties")
            required = schema.get("required", [])
            if isinstance(required, list):
                for req_key in required:
                    if req_key not in value:
                        violations.append(
                            ArgumentViolation(
                                field_path=f"{path}.{req_key}",
                                rule_id="schema_missing_required",
                                severity="medium",
                                message=f"Missing required argument '{req_key}'",
                            )
                        )

            if isinstance(properties, dict):
                additional = schema.get("additionalProperties")
                disallow_extra = additional is False or (
                    additional is None and self._strict_additional_properties and bool(properties)
                )
                for key, item_val in value.items():
                    child_path = f"{path}.{key}"
                    if key in properties and isinstance(properties[key], Mapping):
                        self._validate_against_schema(
                            value=item_val,
                            schema=properties[key],
                            path=child_path,
                            depth=depth + 1,
                            violations=violations,
                        )
                    elif disallow_extra:
                        violations.append(
                            ArgumentViolation(
                                field_path=child_path,
                                rule_id="schema_unexpected_property",
                                severity="high",
                                message=f"Unexpected argument property '{key}' not in schema",
                            )
                        )

        elif isinstance(value, list):
            items_schema = schema.get("items")
            if isinstance(items_schema, Mapping):
                for idx, elem in enumerate(value):
                    self._validate_against_schema(
                        value=elem,
                        schema=items_schema,
                        path=f"{path}[{idx}]",
                        depth=depth + 1,
                        violations=violations,
                    )

    def _scan_security_rules(
        self,
        *,
        value: Any,
        path: str,
        key_name: str,
        depth: int,
        violations: list[ArgumentViolation],
    ) -> None:
        if depth > _MAX_NESTING_DEPTH:
            return

        if isinstance(value, Mapping):
            for key, item in value.items():
                key_str = str(key)
                child_path = f"{path}.{key_str}"
                if key_str.strip().lower() in _FORBIDDEN_OVERRIDE_KEYS:
                    violations.append(
                        ArgumentViolation(
                            field_path=child_path,
                            rule_id="unauthorized_parameter_override",
                            severity="critical",
                            message=f"Unauthorized governance/privilege override key '{key_str}'",
                        )
                    )
                self._scan_security_rules(
                    value=item,
                    path=child_path,
                    key_name=key_str.strip().lower(),
                    depth=depth + 1,
                    violations=violations,
                )
            return

        if isinstance(value, list):
            for idx, item in enumerate(value):
                self._scan_security_rules(
                    value=item,
                    path=f"{path}[{idx}]",
                    key_name=key_name,
                    depth=depth + 1,
                    violations=violations,
                )
            return

        if not isinstance(value, str):
            return

        if len(value) > self._max_string_length:
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="argument_length_exceeded",
                    severity="high",
                    message=(
                        f"String argument length ({len(value)}) exceeds "
                        f"limit ({self._max_string_length})"
                    ),
                )
            )

        if any(p.search(value) for p in _PATH_TRAVERSAL_PATTERNS):
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="path_traversal_detected",
                    severity="critical",
                    message="Path traversal or forbidden system file reference detected",
                )
            )

        if any(p.search(value) for p in _COMMAND_INJECTION_PATTERNS):
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="command_injection_detected",
                    severity="critical",
                    message="Shell command injection metacharacters detected",
                )
            )

        if any(p.search(value) for p in _SQL_INJECTION_PATTERNS):
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="sql_injection_detected",
                    severity="high",
                    message="SQL injection pattern detected in argument",
                )
            )

        if _is_ssrf_value(value):
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="ssrf_target_blocked",
                    severity="critical",
                    message="Metadata endpoint, link-local IP, or forbidden URL scheme blocked",
                )
            )

        if (
            self._block_wildcard_targets
            and any(hint in key_name for hint in _NETWORK_TARGET_KEY_HINTS)
            and value.strip().lower() in _WILDCARD_NETWORK_VALUES
        ):
            violations.append(
                ArgumentViolation(
                    field_path=path,
                    rule_id="wildcard_network_target",
                    severity="high",
                    message=f"Over-broad wildcard network target '{value}' blocked",
                )
            )
