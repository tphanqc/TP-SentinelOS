"""Canonical NATS subject hierarchy and wildcard matching for TP-SentinelOS."""

from __future__ import annotations

import re

_SUBJECT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-*>.]+$")


class Subjects:
    """Canonical event bus subject hierarchy."""

    ALERTS_INGESTED = "sentinel.alerts.ingested"

    INVESTIGATIONS_ALL = "sentinel.investigations.*"
    INVESTIGATIONS_CREATED = "sentinel.investigations.created"
    INVESTIGATIONS_STATE_CHANGED = "sentinel.investigations.state_changed"
    INVESTIGATIONS_COMPLETED = "sentinel.investigations.completed"

    FINDINGS_PUBLISHED = "sentinel.findings.published"

    TRUST_APPROVALS_ALL = "sentinel.trust.approvals.*"
    TRUST_APPROVALS_REQUESTED = "sentinel.trust.approvals.requested"
    TRUST_APPROVALS_DECIDED = "sentinel.trust.approvals.decided"

    EXECUTION_ALL = "sentinel.execution.*"
    EXECUTION_STARTED = "sentinel.execution.started"
    EXECUTION_COMPLETED = "sentinel.execution.completed"
    EXECUTION_ROLLED_BACK = "sentinel.execution.rolled_back"

    AUDIT_ALL = "sentinel.audit.*"
    AUDIT_RECORDED = "sentinel.audit.recorded"

    DLQ_PREFIX = "sentinel.dlq"
    DLQ_ALL = "sentinel.dlq.>"

    ALL_SENTINEL = "sentinel.>"


def validate_subject(subject: str, *, allow_wildcards: bool = False) -> str:
    """Validate a NATS-compatible dot-delimited subject string."""
    stripped = subject.strip()
    if not stripped or not _SUBJECT_TOKEN_RE.match(stripped):
        msg = f"Invalid event bus subject: {subject!r}"
        raise ValueError(msg)

    tokens = stripped.split(".")
    if any(not tok for tok in tokens):
        msg = f"Subject cannot contain empty tokens: {subject!r}"
        raise ValueError(msg)

    for idx, tok in enumerate(tokens):
        if tok in {"*", ">"} and not allow_wildcards:
            msg = f"Wildcard token {tok!r} not permitted when publishing to {subject!r}"
            raise ValueError(msg)
        if tok == ">" and idx != len(tokens) - 1:
            msg = f"Multi-token wildcard '>' must be the final token in {subject!r}"
            raise ValueError(msg)

    return stripped


def dead_letter_subject(original_subject: str) -> str:
    """Return the canonical dead-letter subject for a failed event."""
    clean = validate_subject(original_subject, allow_wildcards=False)
    if clean.startswith(f"{Subjects.DLQ_PREFIX}."):
        return clean
    return f"{Subjects.DLQ_PREFIX}.{clean}"


def subject_matches(pattern: str, subject: str) -> bool:
    """Return True if concrete `subject` matches NATS wildcard `pattern` (`*` and `>`)."""
    pat_tokens = validate_subject(pattern, allow_wildcards=True).split(".")
    sub_tokens = validate_subject(subject, allow_wildcards=False).split(".")

    for i, pat_tok in enumerate(pat_tokens):
        if pat_tok == ">":
            return i < len(sub_tokens)
        if i >= len(sub_tokens):
            return False
        if pat_tok != "*" and pat_tok != sub_tokens[i]:
            return False

    return len(pat_tokens) == len(sub_tokens)
