"""Inbound MCP Secret & PII Detector (DLP) scrubbing credentials and PII before LLM context."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

DLPCategory = Literal[
    "private_key",
    "aws_key",
    "api_key",
    "vault_token",
    "jwt",
    "bearer_token",
    "password",
    "connection_secret",
    "sensitive_field",
    "known_secret",
    "ssn",
    "credit_card",
    "email",
    "custom",
]

SECRET_DLP_CATEGORIES: frozenset[DLPCategory] = frozenset(
    {
        "private_key",
        "aws_key",
        "api_key",
        "vault_token",
        "jwt",
        "bearer_token",
        "password",
        "connection_secret",
        "sensitive_field",
        "known_secret",
    }
)
PII_DLP_CATEGORIES: frozenset[DLPCategory] = frozenset({"ssn", "credit_card", "email"})

_SECRET_PATTERNS: tuple[tuple[DLPCategory, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "api_key",
        re.compile(
            r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{12,}"
            r"|AIza[0-9A-Za-z_\-]{20,}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|xox[baprs]-[A-Za-z0-9\-]{10,})\b"
        ),
    ),
    ("vault_token", re.compile(r"\bhvs\.[A-Za-z0-9_\-]{12,}\b")),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b"),
    ),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*")),
    (
        "connection_secret",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|redis|amqp|nats|mongodb(?:\+srv)?)://[^:\s/@]+:[^@\s/]+@"
        ),
    ),
    (
        "password",
        re.compile(
            r"(?i)\b(?:password|passwd|secret_key|client_secret|api_secret|db_password"
            r"|aws_secret_access_key)\s*[=:]\s*[^\s,;\"']+"
        ),
    ),
)

_PII_PATTERNS: tuple[tuple[DLPCategory, re.Pattern[str]], ...] = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
)

_SENSITIVE_FIELD_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "private_key",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "vault_token",
    "authorization",
    "credential",
)


class DLPFinding(BaseModel):
    """Metadata for a single redacted secret or PII match (never stores plaintext)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: DLPCategory
    field_path: str
    placeholder: str


class DLPInspectionResult(BaseModel):
    """Sanitized MCP response and structured secret/PII redaction summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sanitized_content: Any
    secrets_detected: bool
    pii_detected: bool
    findings: tuple[DLPFinding, ...] = ()
    redaction_counts: dict[str, int] = Field(default_factory=dict)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    return any(token in lowered for token in _SENSITIVE_FIELD_TOKENS)


class SecretAndPIIDetector:
    """Recursively detects and scrubs secrets and PII from untrusted MCP responses."""

    def __init__(
        self,
        *,
        redact_secrets: bool = True,
        redact_pii: bool = True,
        redact_emails: bool = True,
        known_secrets: Iterable[str] = (),
        custom_patterns: Mapping[str, str] | None = None,
    ) -> None:
        self._redact_secrets = redact_secrets
        self._redact_pii = redact_pii
        self._redact_emails = redact_emails
        self._known_secrets = tuple(s for s in known_secrets if s and len(s) >= 6)
        self._custom_patterns: list[tuple[str, re.Pattern[str]]] = []
        for name, raw_regex in (custom_patterns or {}).items():
            self._custom_patterns.append((name, re.compile(raw_regex)))

    def inspect_and_scrub(self, content: Any) -> DLPInspectionResult:
        """Inspect and recursively scrub secrets/PII from `content` before agent exposure."""
        findings: list[DLPFinding] = []
        sanitized = self._scrub_value(content, path="$", findings=findings)

        counts: dict[str, int] = {}
        secrets_detected = False
        pii_detected = False
        for item in findings:
            counts[item.category] = counts.get(item.category, 0) + 1
            if item.category in SECRET_DLP_CATEGORIES or item.category == "custom":
                secrets_detected = True
            if item.category in PII_DLP_CATEGORIES:
                pii_detected = True

        return DLPInspectionResult(
            sanitized_content=sanitized,
            secrets_detected=secrets_detected,
            pii_detected=pii_detected,
            findings=tuple(findings),
            redaction_counts=counts,
        )

    def _scrub_value(
        self,
        value: Any,
        *,
        path: str,
        findings: list[DLPFinding],
    ) -> Any:
        if isinstance(value, Mapping):
            result: dict[str, Any] = {}
            for key, item in value.items():
                key_str = str(key)
                child_path = f"{path}.{key_str}"
                if (
                    self._redact_secrets
                    and _is_sensitive_key(key_str)
                    and isinstance(item, str)
                    and item.strip()
                ):
                    placeholder = "[REDACTED:SENSITIVE_FIELD]"
                    findings.append(
                        DLPFinding(
                            category="sensitive_field",
                            field_path=child_path,
                            placeholder=placeholder,
                        )
                    )
                    result[key_str] = placeholder
                else:
                    result[key_str] = self._scrub_value(
                        item,
                        path=child_path,
                        findings=findings,
                    )
            return result

        if isinstance(value, list):
            return [
                self._scrub_value(elem, path=f"{path}[{idx}]", findings=findings)
                for idx, elem in enumerate(value)
            ]

        if isinstance(value, tuple):
            return [
                self._scrub_value(elem, path=f"{path}[{idx}]", findings=findings)
                for idx, elem in enumerate(value)
            ]

        if isinstance(value, str):
            return self._scrub_text(value, path=path, findings=findings)

        return value

    def _scrub_text(
        self,
        text: str,
        *,
        path: str,
        findings: list[DLPFinding],
    ) -> str:
        scrubbed = text

        if self._redact_secrets:
            for known in self._known_secrets:
                if known in scrubbed:
                    placeholder = "[REDACTED:KNOWN_SECRET]"
                    scrubbed = scrubbed.replace(known, placeholder)
                    findings.append(
                        DLPFinding(
                            category="known_secret",
                            field_path=path,
                            placeholder=placeholder,
                        )
                    )

            for category, pattern in _SECRET_PATTERNS:
                placeholder = f"[REDACTED:{category.upper()}]"
                scrubbed, n_subs = pattern.subn(placeholder, scrubbed)
                for _ in range(n_subs):
                    findings.append(
                        DLPFinding(
                            category=category,
                            field_path=path,
                            placeholder=placeholder,
                        )
                    )

        if self._redact_pii:
            for category, pattern in _PII_PATTERNS:
                if category == "email" and not self._redact_emails:
                    continue
                placeholder = f"[REDACTED:{category.upper()}]"
                scrubbed, n_subs = pattern.subn(placeholder, scrubbed)
                for _ in range(n_subs):
                    findings.append(
                        DLPFinding(
                            category=category,
                            field_path=path,
                            placeholder=placeholder,
                        )
                    )

        for custom_name, pattern in self._custom_patterns:
            placeholder = f"[REDACTED:CUSTOM:{custom_name.upper()}]"
            scrubbed, n_subs = pattern.subn(placeholder, scrubbed)
            for _ in range(n_subs):
                findings.append(
                    DLPFinding(
                        category="custom",
                        field_path=path,
                        placeholder=placeholder,
                    )
                )

        return scrubbed
