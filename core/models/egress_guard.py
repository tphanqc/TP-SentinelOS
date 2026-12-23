"""Outbound sensitive-data governance filter for external LLM providers (§6)."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from core.models.base import ChatMessage, ModelRequest, ProviderLocality

RedactionCategory = Literal[
    "private_key",
    "api_key",
    "aws_key",
    "bearer_token",
    "jwt",
    "password",
    "ssn",
    "credit_card",
    "email",
    "custom",
]

_SECRET_CATEGORIES: frozenset[RedactionCategory] = frozenset(
    {"private_key", "api_key", "aws_key", "bearer_token", "jwt", "password"}
)

_SECRET_RULES: tuple[tuple[RedactionCategory, re.Pattern[str]], ...] = (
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
            r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})\b"
        ),
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*"),
    ),
    (
        "password",
        re.compile(
            r"(?i)\b(?:password|passwd|secret_key|client_secret|api_secret|db_password)\s*[=:]\s*[^\s,;\"']+"
        ),
    ),
)

_PII_RULES: tuple[tuple[RedactionCategory, re.Pattern[str]], ...] = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
)


class DataEgressBlockedError(PermissionError):
    """Raised when outbound model transmission is blocked by DataEgressGuard."""


class RedactionFinding(BaseModel):
    """Record of a single redacted sensitive span before external model transmission."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: RedactionCategory
    placeholder: str
    message_index: int = Field(ge=0)


class EgressInspectionResult(BaseModel):
    """Outcome of inspecting a `ModelRequest` for outbound data governance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sanitized_request: ModelRequest
    allowed: bool
    locality_required: ProviderLocality | None = None
    redactions: tuple[RedactionFinding, ...] = ()
    blocked_reason: str | None = None


class DataEgressPolicy(BaseModel):
    """Configurable policy governing outbound secrets and PII sent to external LLMs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    block_restricted_external: bool = True
    redact_secrets_external: bool = True
    redact_pii_external: bool = True
    block_if_secrets_found_external: bool = False
    custom_patterns: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _enforce_restricted_invariant(self) -> DataEgressPolicy:
        if not self.block_restricted_external:
            msg = "block_restricted_external cannot be disabled"
            raise ValueError(msg)
        for name, pattern in self.custom_patterns.items():
            try:
                re.compile(pattern)
            except re.error as exc:
                msg = f"Invalid custom regex pattern {name!r}: {exc}"
                raise ValueError(msg) from exc
        return self


class DataEgressGuard:
    """Enforces §6 outbound data governance before any prompt leaves the host boundary.

    - Payloads marked `data_sensitivity="restricted"` are unconditionally blocked from
      `external_cloud` providers and must be routed strictly to a `local` model provider.
    - For non-restricted payloads sent to `external_cloud` providers, secrets (API keys,
      private keys, bearer tokens, JWTs, passwords) and configurable PII patterns are
      redacted with opaque placeholders (or hard-blocked when configured).
    """

    def __init__(self, policy: DataEgressPolicy | None = None) -> None:
        self._policy = policy or DataEgressPolicy()
        self._compiled_custom: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
            (name, re.compile(pattern)) for name, pattern in self._policy.custom_patterns.items()
        )

    @property
    def policy(self) -> DataEgressPolicy:
        return self._policy

    def inspect(
        self,
        request: ModelRequest,
        *,
        target_locality: ProviderLocality,
    ) -> EgressInspectionResult:
        """Inspect and sanitize `request` for transmission to `target_locality`.

        Raises `DataEgressBlockedError` if external transmission is prohibited.
        """
        if target_locality == "local":
            return EgressInspectionResult(
                sanitized_request=request,
                allowed=True,
                locality_required="local" if request.data_sensitivity == "restricted" else None,
            )

        # External cloud transmission: restricted payloads are ALWAYS blocked
        if request.data_sensitivity == "restricted":
            msg = (
                "Restricted payload blocked from external_cloud provider; "
                "must route strictly to a local model provider"
            )
            raise DataEgressBlockedError(msg)

        redactions: list[RedactionFinding] = []
        sanitized_messages: list[ChatMessage] = []
        counter = 0

        for idx, message in enumerate(request.messages):
            text = message.content

            if self._policy.redact_secrets_external or self._policy.block_if_secrets_found_external:
                for category, pattern in _SECRET_RULES:
                    text, counter = self._apply_rule(
                        text=text,
                        category=category,
                        pattern=pattern,
                        message_index=idx,
                        counter=counter,
                        redactions=redactions,
                    )

            if self._policy.redact_pii_external:
                for category, pattern in _PII_RULES:
                    text, counter = self._apply_rule(
                        text=text,
                        category=category,
                        pattern=pattern,
                        message_index=idx,
                        counter=counter,
                        redactions=redactions,
                    )

            for custom_name, custom_pattern in self._compiled_custom:
                text, counter = self._apply_rule(
                    text=text,
                    category="custom",
                    pattern=custom_pattern,
                    message_index=idx,
                    counter=counter,
                    redactions=redactions,
                    label_override=custom_name.upper(),
                )

            sanitized_messages.append(message.model_copy(update={"content": text}))

        secret_hits = [r for r in redactions if r.category in _SECRET_CATEGORIES]
        if self._policy.block_if_secrets_found_external and secret_hits:
            categories = sorted({r.category for r in secret_hits})
            msg = (
                f"External transmission blocked due to detected secrets: {', '.join(categories)}"
            )
            raise DataEgressBlockedError(msg)

        sanitized_request = request.model_copy(update={"messages": tuple(sanitized_messages)})
        return EgressInspectionResult(
            sanitized_request=sanitized_request,
            allowed=True,
            redactions=tuple(redactions),
        )

    @staticmethod
    def _apply_rule(
        *,
        text: str,
        category: RedactionCategory,
        pattern: re.Pattern[str],
        message_index: int,
        counter: int,
        redactions: list[RedactionFinding],
        label_override: str | None = None,
    ) -> tuple[str, int]:
        label = label_override or category.upper()

        def _replace(_match: re.Match[str]) -> str:
            nonlocal counter
            counter += 1
            placeholder = f"[REDACTED_{label}_{counter}]"
            redactions.append(
                RedactionFinding(
                    category=category,
                    placeholder=placeholder,
                    message_index=message_index,
                )
            )
            return placeholder

        updated = pattern.sub(_replace, text)
        return updated, counter
