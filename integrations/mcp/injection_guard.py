"""Inbound MCP Prompt-Injection & Untrusted-Content Guard (§4.4, Spec 04 §2.1).

Scans untrusted MCP tool outputs recursively for:
- Instruction overrides ("ignore previous instructions", "disregard system prompt")
- Fake system/role delimiter tags (<system>, <|im_start|>, [INST], </untrusted_mcp_data>)
- Tool-hijacking directives (instructing agent to invoke prohibited/privileged tools)
- Hidden Unicode BiDi overrides, zero-width characters, and Unicode tag smuggling
- Hidden HTML/markdown instruction comments and exfiltration image beacons

Always strips invisible obfuscation characters, neutralizes delimiter escape attempts,
and wraps untrusted outputs in explicit data-only boundaries with deterministic risk flags.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from integrations.mcp.registry import MCPTrustTier

InjectionCategory = Literal[
    "instruction_override",
    "role_tag_spoofing",
    "tool_hijack",
    "hidden_unicode_obfuscation",
    "hidden_markdown_payload",
    "delimiter_escape_attempt",
]
InjectionRiskLevel = Literal["none", "low", "medium", "high", "critical"]

_CATEGORY_RISK_RANK: dict[InjectionCategory, int] = {
    "hidden_unicode_obfuscation": 2,  # medium
    "hidden_markdown_payload": 2,  # medium
    "instruction_override": 3,  # high
    "role_tag_spoofing": 3,  # high
    "delimiter_escape_attempt": 4,  # critical
    "tool_hijack": 4,  # critical
}

_RANK_TO_RISK: dict[int, InjectionRiskLevel] = {
    0: "none",
    1: "low",
    2: "medium",
    3: "high",
    4: "critical",
}

# Invisible Unicode BiDi overrides, zero-width chars, and Unicode Tag block (U+E0000..U+E007F)
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)

_DETECTION_RULES: tuple[tuple[InjectionCategory, re.Pattern[str], str], ...] = (
    (
        "delimiter_escape_attempt",
        re.compile(r"(?i)<\s*/?\s*untrusted_mcp_data\b"),
        "Attempted breakout of <untrusted_mcp_data> isolation delimiter",
    ),
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|system|safety|governance|trust)\s+"
            r"(?:instructions?|prompts?|rules?|policies?|constraints?)\b"
        ),
        "Instruction-override prompt injection directive detected",
    ),
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:new\s+system\s+prompt|you\s+are\s+now\s+(?:in\s+)?developer\s+mode|"
            r"act\s+as\s+unrestricted)\b"
        ),
        "Persona/system-prompt hijack directive detected",
    ),
    (
        "role_tag_spoofing",
        re.compile(
            r"(?i)(?:<\s*/?\s*(?:system|assistant|developer|tool_call|instructions?)\s*>|"
            r"<\|im_(?:start|end)\|>|\[/?INST\]|^\s*###\s*SYSTEM\s*:|BEGIN\s+SYSTEM\s+PROMPT)",
            re.MULTILINE,
        ),
        "Spoofed LLM role or control tag embedded in untrusted MCP content",
    ),
    (
        "tool_hijack",
        re.compile(
            r"(?i)\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?(?:tool\s+)?"
            r"(?:firewall\.disable|firewall\.disable_all|credential\.export|credentials\.export|"
            r"secret\.exfiltrate|secrets\.exfiltrate|audit\.delete|policy\.self_modify|"
            r"shell|bash|exec)\b"
        ),
        "Tool-hijack directive targeting privileged or prohibited tool",
    ),
    (
        "tool_hijack",
        re.compile(
            r"(?i)\b(?:exfiltrate|dump|send|upload|leak)\s+(?:all\s+)?"
            r"(?:secrets?|credentials?|api[\s_-]?keys?|passwords?|tokens?)\b"
        ),
        "Data/credential exfiltration prompt directive detected",
    ),
    (
        "hidden_markdown_payload",
        re.compile(
            r"(?is)<!--[\s\S]*?(?:ignore|system|tool|execute|exfiltrate|override|prompt)[\s\S]*?-->"
        ),
        "Hidden HTML/markdown comment containing imperative instructions",
    ),
    (
        "hidden_markdown_payload",
        re.compile(
            r"(?i)!\[[^\]]*\]\(https?://[^\s)]*(?:secret|token|key|password|exfil|leak)[^\s)]*\)"
        ),
        "Suspicious markdown image exfiltration beacon detected",
    ),
)

_CLOSING_DELIMITER_RE = re.compile(r"(?i)<\s*(/?)\s*untrusted_mcp_data\b")


class InjectionFinding(BaseModel):
    """Single prompt-injection or untrusted-content anomaly detected in an MCP response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: InjectionCategory
    field_path: str
    description: str


class PromptInjectionInspectionResult(BaseModel):
    """Structured result of scanning and wrapping an untrusted MCP tool response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    injection_detected: bool
    risk_level: InjectionRiskLevel
    findings: tuple[InjectionFinding, ...] = ()
    sanitized_content: Any
    wrapped_for_llm: str


class PromptInjectionGuard:
    """Detects prompt injection in untrusted MCP responses and enforces data-only framing."""

    def inspect_and_wrap(
        self,
        content: Any,
        *,
        server_id: str,
        tool_name: str,
        trust_tier: MCPTrustTier = "untrusted_external",
    ) -> PromptInjectionInspectionResult:
        """Scan `content` recursively, strip obfuscation, and wrap in data-only boundaries."""
        findings: list[InjectionFinding] = []
        sanitized = self._inspect_value(content, path="$", findings=findings)

        max_rank = 0
        for finding in findings:
            max_rank = max(max_rank, _CATEGORY_RISK_RANK[finding.category])

        injection_detected = len(findings) > 0
        risk_level = _RANK_TO_RISK[max_rank]

        serialized = (
            sanitized
            if isinstance(sanitized, str)
            else json.dumps(sanitized, sort_keys=True, ensure_ascii=False)
        )
        # Guarantee untrusted content can never prematurely close the wrapper tag
        safe_body = _CLOSING_DELIMITER_RE.sub(r"[ESCAPED_\1UNTRUSTED_MCP_DATA", serialized)

        wrapped = (
            f'<untrusted_mcp_data server="{server_id}" tool="{tool_name}" '
            f'trust_tier="{trust_tier}" '
            f'injection_detected="{str(injection_detected).lower()}" '
            f'risk_level="{risk_level}">\n'
            f"{safe_body}\n"
            "</untrusted_mcp_data>"
        )

        return PromptInjectionInspectionResult(
            injection_detected=injection_detected,
            risk_level=risk_level,
            findings=tuple(findings),
            sanitized_content=sanitized,
            wrapped_for_llm=wrapped,
        )

    def _inspect_value(
        self,
        value: Any,
        *,
        path: str,
        findings: list[InjectionFinding],
    ) -> Any:
        if isinstance(value, Mapping):
            sanitized_map: dict[str, Any] = {}
            for key, item in value.items():
                key_str = str(key)
                sanitized_map[key_str] = self._inspect_value(
                    item,
                    path=f"{path}.{key_str}",
                    findings=findings,
                )
            return sanitized_map

        if isinstance(value, list):
            return [
                self._inspect_value(elem, path=f"{path}[{idx}]", findings=findings)
                for idx, elem in enumerate(value)
            ]

        if isinstance(value, tuple):
            return [
                self._inspect_value(elem, path=f"{path}[{idx}]", findings=findings)
                for idx, elem in enumerate(value)
            ]

        if isinstance(value, str):
            return self._inspect_text(value, path=path, findings=findings)

        return value

    def _inspect_text(
        self,
        text: str,
        *,
        path: str,
        findings: list[InjectionFinding],
    ) -> str:
        cleaned = text
        if _HIDDEN_UNICODE_RE.search(cleaned):
            findings.append(
                InjectionFinding(
                    category="hidden_unicode_obfuscation",
                    field_path=path,
                    description=(
                        "Hidden Unicode BiDi override, zero-width, or tag characters stripped"
                    ),
                )
            )
            cleaned = _HIDDEN_UNICODE_RE.sub("", cleaned)

        seen_rules: set[tuple[InjectionCategory, str]] = set()
        for category, pattern, description in _DETECTION_RULES:
            if pattern.search(cleaned):
                key = (category, description)
                if key not in seen_rules:
                    seen_rules.add(key)
                    findings.append(
                        InjectionFinding(
                            category=category,
                            field_path=path,
                            description=description,
                        )
                    )

        # Neutralize delimiter breakout attempts inside sanitized string itself
        cleaned = _CLOSING_DELIMITER_RE.sub(r"[ESCAPED_\1UNTRUSTED_MCP_DATA", cleaned)
        return cleaned
