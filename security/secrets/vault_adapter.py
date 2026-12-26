"""Isolated SecretsProvider adapters (HashiCorp Vault HTTP + encrypted local/env).

Architectural invariants:
- Credentials are resolved exclusively inside isolated integration executors,
  model provider transports, or security subsystems — NEVER inside agent prompts,
  LLM context, or agent memory.
- `SecretValue` always renders as `***REDACTED***` in `str()` and `repr()`.
- Access attempts from agent identities (`agent:*`) or untrusted caller types
  are hard-denied with `SecretAccessDeniedError` and audited.
- Providers fail closed on missing credentials, malformed Vault payloads, or HTTP errors.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

import httpx
from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from security.audit.ledger import AuditEventType, AuditLedger

SecretCallerType = Literal[
    "integration_executor",
    "model_provider",
    "security_subsystem",
]

_FORBIDDEN_CALLER_PREFIXES: tuple[str, ...] = (
    "agent:",
    "llm:",
    "prompt:",
    "memory:",
    "skill_prompt:",
)


class SecretsProviderError(Exception):
    """Base error raised on fail-closed secret storage or retrieval failures."""


class SecretNotFoundError(SecretsProviderError):
    """Raised when a requested secret does not exist in the configured provider."""


class SecretAccessDeniedError(SecretsProviderError):
    """Raised when an unauthorized caller (e.g., an AI agent) requests a secret."""


class SecretAccessContext(BaseModel):
    """Caller identity and purpose metadata required for every secret lookup."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    caller_type: SecretCallerType
    caller_id: str = Field(min_length=1, max_length=128)
    purpose: str = Field(min_length=1, max_length=256)
    trace_id: str = Field(default="unknown", min_length=1, max_length=64)
    investigation_id: str | None = Field(default=None, max_length=64)

    @field_validator("caller_id", "purpose", "trace_id")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "Field cannot be blank"
            raise ValueError(msg)
        return stripped


class SecretValue:
    """Opaque secret wrapper that prevents accidental logging or string formatting."""

    __slots__ = ("_fingerprint", "_name", "_value")

    def __init__(self, name: str, value: str) -> None:
        if not name.strip():
            msg = "Secret name cannot be empty"
            raise ValueError(msg)
        if not value:
            msg = f"Secret '{name}' cannot have an empty value"
            raise ValueError(msg)
        self._name = name.strip()
        self._value = value
        self._fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

    @property
    def name(self) -> str:
        """Return the logical secret identifier."""
        return self._name

    def reveal(self) -> str:
        """Return raw plaintext strictly for transport dispatch inside an executor."""
        return self._value

    def fingerprint(self) -> str:
        """Return non-reversible 16-hex-char SHA-256 fingerprint for safe correlation."""
        return self._fingerprint

    def __repr__(self) -> str:
        return f"SecretValue(name={self._name!r}, value='***REDACTED***')"

    def __str__(self) -> str:
        return "***REDACTED***"


@runtime_checkable
class SecretsProvider(Protocol):
    """Unified async interface for isolated credential resolution."""

    async def get_secret(self, name: str, *, context: SecretAccessContext) -> SecretValue:
        """Retrieve a secret strictly for an authorized executor context."""
        ...

    async def has_secret(self, name: str) -> bool:
        """Return True if `name` is available without revealing its plaintext value."""
        ...


def _normalize_secret_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        msg = "Secret name cannot be empty"
        raise ValueError(msg)
    return cleaned


async def _enforce_caller_boundary(
    name: str,
    context: SecretAccessContext,
    audit_ledger: AuditLedger | None,
) -> None:
    """Reject any agent/LLM caller attempting to retrieve credentials."""
    lowered = context.caller_id.lower()
    if lowered.startswith(_FORBIDDEN_CALLER_PREFIXES):
        if audit_ledger is not None:
            await audit_ledger.append(
                event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
                actor=context.caller_id,
                trace_id=context.trace_id,
                decision="deny",
                investigation_id=context.investigation_id,
                details={
                    "secret_name": name,
                    "caller_type": context.caller_type,
                    "purpose": context.purpose,
                    "reason": "Direct agent/LLM secret retrieval is strictly forbidden",
                },
            )
        msg = f"Caller '{context.caller_id}' is not permitted to retrieve secret '{name}'"
        raise SecretAccessDeniedError(msg)


async def _audit_secret_access(
    name: str,
    context: SecretAccessContext,
    audit_ledger: AuditLedger | None,
    *,
    backend: str,
    fingerprint: str,
) -> None:
    if audit_ledger is None:
        return
    await audit_ledger.append(
        event_type=AuditEventType.SECRET_ACCESSED,
        actor=context.caller_id,
        trace_id=context.trace_id,
        decision="allow",
        investigation_id=context.investigation_id,
        details={
            "backend": backend,
            "caller_type": context.caller_type,
            "fingerprint": fingerprint,
            "purpose": context.purpose,
            "secret_name": name,
        },
    )


class EncryptedLocalSecretsProvider:
    """Fernet-encrypted local secrets store with optional env-var fallback.

    Secrets are encrypted in memory and (when `vault_file` is supplied) persisted
    to disk with `0600` permissions using authenticated encryption (`Fernet`).
    """

    def __init__(
        self,
        *,
        master_key: bytes | str | None = None,
        vault_file: Path | None = None,
        env_prefix: str | None = "SENTINEL_SECRET_",
        env_source: Mapping[str, str] | None = None,
        audit_ledger: AuditLedger | None = None,
    ) -> None:
        raw_key = Fernet.generate_key() if master_key is None else (
            master_key.encode("ascii") if isinstance(master_key, str) else master_key
        )
        try:
            self._fernet = Fernet(raw_key)
        except Exception as exc:
            msg = "Invalid Fernet master_key for EncryptedLocalSecretsProvider"
            raise ValueError(msg) from exc

        self._vault_file = vault_file
        self._env_prefix = env_prefix
        self._env_source = env_source
        self._audit_ledger = audit_ledger
        self._encrypted_entries: dict[str, bytes] = {}

        if self._vault_file is not None and self._vault_file.exists():
            self._load_from_disk()

    @staticmethod
    def generate_master_key() -> bytes:
        """Generate a fresh 256-bit Fernet master key."""
        return Fernet.generate_key()

    def _env_var_name(self, secret_name: str) -> str | None:
        if self._env_prefix is None:
            return None
        normalized = secret_name.upper().replace("/", "_").replace(".", "_").replace("-", "_")
        return f"{self._env_prefix}{normalized}"

    def _lookup_env(self, secret_name: str) -> str | None:
        env_key = self._env_var_name(secret_name)
        if env_key is None:
            return None
        source = self._env_source if self._env_source is not None else os.environ
        val = source.get(env_key)
        return val if val else None

    def _load_from_disk(self) -> None:
        assert self._vault_file is not None
        raw = json.loads(self._vault_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            msg = "Encrypted vault file must contain a JSON object"
            raise SecretsProviderError(msg)
        self._encrypted_entries = {
            str(k): str(v).encode("ascii") for k, v in raw.items()
        }

    def _persist_to_disk(self) -> None:
        if self._vault_file is None:
            return
        self._vault_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {k: v.decode("ascii") for k, v in sorted(self._encrypted_entries.items())}
        tmp_path = self._vault_file.with_suffix(f"{self._vault_file.suffix}.tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
        os.replace(tmp_path, self._vault_file)
        os.chmod(self._vault_file, 0o600)

    def set_secret(self, name: str, plaintext: str) -> None:
        """Encrypt and store a secret under `name`."""
        cleaned = _normalize_secret_name(name)
        if not plaintext:
            msg = f"Cannot store empty secret for '{cleaned}'"
            raise ValueError(msg)
        token = self._fernet.encrypt(plaintext.encode("utf-8"))
        self._encrypted_entries[cleaned] = token
        self._persist_to_disk()

    def delete_secret(self, name: str) -> None:
        """Remove a stored secret if present."""
        cleaned = _normalize_secret_name(name)
        self._encrypted_entries.pop(cleaned, None)
        self._persist_to_disk()

    def rotate_master_key(self, new_master_key: bytes | str) -> None:
        """Atomically re-encrypt all stored entries under `new_master_key`."""
        key_bytes = (
            new_master_key.encode("ascii")
            if isinstance(new_master_key, str)
            else new_master_key
        )
        try:
            new_fernet = Fernet(key_bytes)
        except Exception as exc:
            msg = "Invalid replacement Fernet master key"
            raise ValueError(msg) from exc

        re_encrypted: dict[str, bytes] = {}
        try:
            for name, ciphertext in self._encrypted_entries.items():
                plaintext = self._fernet.decrypt(ciphertext)
                re_encrypted[name] = new_fernet.encrypt(plaintext)
        except InvalidToken as exc:
            msg = "Failed to decrypt existing secrets during master key rotation"
            raise SecretsProviderError(msg) from exc

        self._fernet = new_fernet
        self._encrypted_entries = re_encrypted
        self._persist_to_disk()

    def scrub_text(self, text: str) -> str:
        """Redact any known stored secret values from outbound text or logs."""
        redacted = text
        for ciphertext in self._encrypted_entries.values():
            try:
                plaintext = self._fernet.decrypt(ciphertext).decode("utf-8")
            except InvalidToken:
                continue
            if plaintext and plaintext in redacted:
                redacted = redacted.replace(plaintext, "***REDACTED***")
        return redacted

    async def has_secret(self, name: str) -> bool:
        """Return True if the secret exists in encrypted storage or env fallback."""
        cleaned = _normalize_secret_name(name)
        if cleaned in self._encrypted_entries:
            return True
        return self._lookup_env(cleaned) is not None

    async def get_secret(self, name: str, *, context: SecretAccessContext) -> SecretValue:
        """Decrypt and return `SecretValue` strictly for an authorized executor context."""
        cleaned = _normalize_secret_name(name)
        await _enforce_caller_boundary(cleaned, context, self._audit_ledger)

        ciphertext = self._encrypted_entries.get(cleaned)
        if ciphertext is not None:
            try:
                plaintext = self._fernet.decrypt(ciphertext).decode("utf-8")
            except InvalidToken as exc:
                msg = f"Failed to decrypt stored secret '{cleaned}'"
                raise SecretsProviderError(msg) from exc
            secret = SecretValue(cleaned, plaintext)
            await _audit_secret_access(
                cleaned,
                context,
                self._audit_ledger,
                backend="encrypted_local",
                fingerprint=secret.fingerprint(),
            )
            return secret

        env_value = self._lookup_env(cleaned)
        if env_value is not None:
            secret = SecretValue(cleaned, env_value)
            await _audit_secret_access(
                cleaned,
                context,
                self._audit_ledger,
                backend="env_fallback",
                fingerprint=secret.fingerprint(),
            )
            return secret

        msg = f"Secret '{cleaned}' not found in EncryptedLocalSecretsProvider"
        raise SecretNotFoundError(msg)


class VaultSecretsProvider:
    """Async HashiCorp Vault HTTP adapter supporting KV v2 and KV v1 engines.

    Supports injectable `httpx.AsyncBaseTransport` for hermetic testing and fails
    closed on HTTP 401/403/5xx, timeouts, or unexpected response schemas.
    """

    def __init__(
        self,
        *,
        vault_addr: str,
        vault_token: str | SecretStr,
        mount_point: str = "secret",
        kv_version: Literal[1, 2] = 2,
        namespace: str | None = None,
        timeout_seconds: float = 3.0,
        cache_ttl_seconds: float = 0.0,
        transport: httpx.AsyncBaseTransport | None = None,
        audit_ledger: AuditLedger | None = None,
    ) -> None:
        cleaned_addr = vault_addr.strip().rstrip("/")
        if not cleaned_addr.startswith(("http://", "https://")):
            msg = "vault_addr must use http:// or https:// scheme"
            raise ValueError(msg)
        token_obj = (
            vault_token
            if isinstance(vault_token, SecretStr)
            else SecretStr(vault_token.strip())
        )
        if not token_obj.get_secret_value():
            msg = "vault_token cannot be empty"
            raise ValueError(msg)
        if timeout_seconds <= 0:
            msg = "timeout_seconds must be positive"
            raise ValueError(msg)
        if cache_ttl_seconds < 0:
            msg = "cache_ttl_seconds cannot be negative"
            raise ValueError(msg)

        self._vault_addr = cleaned_addr
        self._vault_token = token_obj
        self._mount_point = mount_point.strip().strip("/")
        self._kv_version = kv_version
        self._namespace = namespace.strip() if namespace else None
        self._timeout_seconds = timeout_seconds
        self._cache_ttl_seconds = cache_ttl_seconds
        self._transport = transport
        self._audit_ledger = audit_ledger
        self._cache: dict[str, tuple[float, SecretValue]] = {}

    def __repr__(self) -> str:
        return (
            f"VaultSecretsProvider(vault_addr={self._vault_addr!r}, "
            f"mount_point={self._mount_point!r}, kv_version={self._kv_version}, "
            "vault_token='***REDACTED***')"
        )

    def clear_cache(self) -> None:
        """Evict all cached Vault secrets from memory."""
        self._cache.clear()

    def _split_path_and_field(self, name: str) -> tuple[str, str]:
        """Parse `path#field` syntax; defaults field name to `'value'`."""
        cleaned = _normalize_secret_name(name)
        if "#" in cleaned:
            path, field_name = cleaned.split("#", 1)
            path = path.strip().strip("/")
            field_name = field_name.strip()
            if not path or not field_name:
                msg = f"Invalid Vault secret specifier '{name}'"
                raise ValueError(msg)
            return path, field_name
        return cleaned.strip("/"), "value"

    def _build_url(self, secret_path: str) -> str:
        if self._kv_version == 2:
            return f"{self._vault_addr}/v1/{self._mount_point}/data/{secret_path}"
        return f"{self._vault_addr}/v1/{self._mount_point}/{secret_path}"

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "X-Vault-Token": self._vault_token.get_secret_value(),
            "Accept": "application/json",
        }
        if self._namespace:
            headers["X-Vault-Namespace"] = self._namespace
        return headers

    async def _fetch_secret_payload(self, secret_path: str) -> dict[str, Any]:
        url = self._build_url(secret_path)
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=self._timeout_seconds,
            ) as client:
                response = await client.get(url, headers=self._build_headers())
        except httpx.HTTPError as exc:
            msg = f"Vault transport error retrieving '{secret_path}': {type(exc).__name__}"
            raise SecretsProviderError(msg) from exc

        if response.status_code == 404:
            msg = f"Vault secret path '{secret_path}' not found"
            raise SecretNotFoundError(msg)
        if response.status_code in {401, 403}:
            msg = f"Vault denied access to '{secret_path}' (HTTP {response.status_code})"
            raise SecretAccessDeniedError(msg)
        if response.status_code != 200:
            msg = f"Vault returned unexpected HTTP {response.status_code} for '{secret_path}'"
            raise SecretsProviderError(msg)

        try:
            body = response.json()
        except ValueError as exc:
            msg = f"Vault returned malformed JSON for '{secret_path}'"
            raise SecretsProviderError(msg) from exc

        if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
            msg = f"Vault response missing 'data' object for '{secret_path}'"
            raise SecretsProviderError(msg)

        if self._kv_version == 2:
            nested = body["data"].get("data")
            if not isinstance(nested, dict):
                msg = f"Vault KV v2 response missing 'data.data' object for '{secret_path}'"
                raise SecretsProviderError(msg)
            return dict(nested)

        return dict(body["data"])

    async def has_secret(self, name: str) -> bool:
        """Return True if the specified Vault path and field exist."""
        secret_path, field_name = self._split_path_and_field(name)
        try:
            data = await self._fetch_secret_payload(secret_path)
        except SecretNotFoundError:
            return False
        raw = data.get(field_name)
        return isinstance(raw, str) and bool(raw)

    async def get_secret(self, name: str, *, context: SecretAccessContext) -> SecretValue:
        """Fetch a secret from Vault strictly for an authorized executor context."""
        cleaned = _normalize_secret_name(name)
        await _enforce_caller_boundary(cleaned, context, self._audit_ledger)

        now = time.monotonic()
        if self._cache_ttl_seconds > 0:
            cached = self._cache.get(cleaned)
            if cached is not None and cached[0] > now:
                secret = cached[1]
                await _audit_secret_access(
                    cleaned,
                    context,
                    self._audit_ledger,
                    backend="hashicorp_vault_cache",
                    fingerprint=secret.fingerprint(),
                )
                return secret

        secret_path, field_name = self._split_path_and_field(cleaned)
        data = await self._fetch_secret_payload(secret_path)
        raw_val = data.get(field_name)
        if not isinstance(raw_val, str) or not raw_val:
            msg = f"Vault secret field '{field_name}' not found at '{secret_path}'"
            raise SecretNotFoundError(msg)

        secret = SecretValue(cleaned, raw_val)
        if self._cache_ttl_seconds > 0:
            self._cache[cleaned] = (now + self._cache_ttl_seconds, secret)

        await _audit_secret_access(
            cleaned,
            context,
            self._audit_ledger,
            backend="hashicorp_vault",
            fingerprint=secret.fingerprint(),
        )
        return secret
