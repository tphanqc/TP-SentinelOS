"""Fail-closed async Open Policy Agent (OPA) HTTP client for AgentTrust.

Architectural invariants:
- Queries `POST {opa_url}/v1/data/{policy_path}` with strict bounded timeout.
- Fail-closed guarantee: ANY timeout, network error, non-200 HTTP status,
  malformed JSON, missing `result`, or unrecognized `effect` immediately resolves
  to `PolicyDecision(effect="deny", source="fail_closed")`.
- Defense-in-depth: Hard-coded `PROHIBITED_ACTIONS` ALWAYS resolve to `deny`
  even if an external OPA endpoint erroneously returned `allow`.
"""

from __future__ import annotations

from typing import Protocol, cast, runtime_checkable

import httpx

from core.schemas.actions import TrustDecisionOutcome
from security.policy_engine.local_evaluator import PolicyDecision, PolicyInput
from security.risk_engine.prohibited import is_prohibited_tool, normalize_tool_id

DEFAULT_OPA_POLICY_PATH = "sentinel/authz/decision"
VALID_POLICY_EFFECTS: frozenset[str] = frozenset(
    {
        "allow",
        "allow_enhanced_log",
        "require_validation",
        "require_approval",
        "deny",
    }
)


@runtime_checkable
class PolicyEngine(Protocol):
    """Unified async policy evaluation protocol implemented by OPA and local evaluators."""

    async def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        """Evaluate `policy_input` and return a deterministic `PolicyDecision`."""
        ...


def _fail_closed(reason: str, rule: str = "opa_fail_closed") -> PolicyDecision:
    return PolicyDecision(
        effect="deny",
        matched_rules=(rule,),
        reasons=(reason,),
        source="fail_closed",
    )


class OpaPolicyClient:
    """Async HTTP client for a remote OPA daemon enforcing strict fail-closed semantics."""

    def __init__(
        self,
        *,
        opa_url: str = "http://127.0.0.1:8181",
        policy_path: str = DEFAULT_OPA_POLICY_PATH,
        timeout_seconds: float = 2.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        cleaned_url = opa_url.strip().rstrip("/")
        if not cleaned_url.startswith(("http://", "https://")):
            msg = "opa_url must use http:// or https:// scheme"
            raise ValueError(msg)
        cleaned_path = policy_path.strip().strip("/")
        if not cleaned_path:
            msg = "policy_path cannot be empty"
            raise ValueError(msg)
        if timeout_seconds <= 0.0 or timeout_seconds > 10.0:
            msg = "timeout_seconds must be within (0.0, 10.0]"
            raise ValueError(msg)

        self._opa_url = cleaned_url
        self._policy_path = cleaned_path
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def decision_url(self) -> str:
        """Return the full OPA Data API decision endpoint URL."""
        return f"{self._opa_url}/v1/data/{self._policy_path}"

    async def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        """Query OPA and return a deterministic decision; always fail closed to `deny`."""
        tool_id = normalize_tool_id(policy_input.action.tool_id)
        if is_prohibited_tool(tool_id):
            return _fail_closed(
                f"Tool '{tool_id}' is unconditionally prohibited before OPA dispatch",
                rule="prohibited_action",
            )

        payload = policy_input.to_opa_payload()
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=self._timeout_seconds,
            ) as client:
                response = await client.post(self.decision_url, json=payload)
        except httpx.TimeoutException:
            return _fail_closed(
                f"OPA policy evaluation timed out after {self._timeout_seconds:.2f}s",
                rule="opa_timeout_deny",
            )
        except httpx.HTTPError as exc:
            return _fail_closed(
                f"OPA transport error ({type(exc).__name__}); defaulting to deny",
                rule="opa_transport_error_deny",
            )

        if response.status_code != 200:
            return _fail_closed(
                f"OPA returned HTTP {response.status_code}; defaulting to deny",
                rule="opa_http_error_deny",
            )

        try:
            body = response.json()
        except ValueError:
            return _fail_closed(
                "OPA returned malformed JSON payload; defaulting to deny",
                rule="opa_malformed_json_deny",
            )

        if not isinstance(body, dict) or not isinstance(body.get("result"), dict):
            return _fail_closed(
                "OPA returned undefined or non-object result; defaulting to deny",
                rule="opa_undefined_decision_deny",
            )

        result = body["result"]
        raw_effect = result.get("effect")
        if not isinstance(raw_effect, str) or raw_effect not in VALID_POLICY_EFFECTS:
            return _fail_closed(
                f"OPA returned unrecognized policy effect {raw_effect!r}; defaulting to deny",
                rule="opa_invalid_effect_deny",
            )

        raw_rules = result.get("matched_rules", [])
        raw_reasons = result.get("reasons", [])
        matched_rules = (
            tuple(str(r) for r in raw_rules) if isinstance(raw_rules, list) else ()
        )
        reasons = tuple(str(r) for r in raw_reasons) if isinstance(raw_reasons, list) else ()

        return PolicyDecision(
            effect=cast(TrustDecisionOutcome, raw_effect),
            matched_rules=matched_rules,
            reasons=reasons,
            source="opa",
        )
