"""Working Memory tier: investigation-scoped Redis/in-memory blackboard and scratchpad.

Architectural invariants (Spec 05 §1):
- Strictly isolated per `investigation_id` under key namespace `wm:{investigation_id}:*`.
- Supports atomic versioned blackboard updates, deduplicated entity scratchpad,
  per-investigation query result caching, and deterministic TTL expiration cleanup.
- Implements `core.runtime.context.WorkingMemoryPort` (`get`, `set`, `snapshot`).
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

DEFAULT_WORKING_MEMORY_TTL_SECONDS = 86_400  # 24 hours


class WorkingMemoryConflictError(RuntimeError):
    """Raised when an atomic blackboard update fails optimistic version validation."""


class ScratchpadEntity(BaseModel):
    """Normalized entity recorded in an investigation's shared working-memory scratchpad."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entity_type: str = Field(min_length=1, max_length=64)
    value: str = Field(min_length=1, max_length=512)
    source_agent: str = Field(default="unknown", min_length=1, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


@runtime_checkable
class AsyncRedisLike(Protocol):
    """Minimal async Redis client protocol compatible with `redis.asyncio.Redis`."""

    async def get(self, name: str) -> bytes | str | None: ...

    async def set(self, name: str, value: str, *, ex: int | None = None) -> Any: ...

    async def delete(self, *names: str) -> Any: ...

    def scan_iter(self, match: str) -> AsyncIterator[bytes | str]: ...


class _InMemoryEntry:
    __slots__ = ("expires_at", "raw_json")

    def __init__(self, raw_json: str, expires_at: datetime) -> None:
        self.raw_json = raw_json
        self.expires_at = expires_at


class WorkingMemory:
    """Investigation-scoped shared Working Memory (Redis-backed with in-memory fallback)."""

    def __init__(
        self,
        *,
        redis_client: AsyncRedisLike | None = None,
        default_ttl_seconds: int = DEFAULT_WORKING_MEMORY_TTL_SECONDS,
    ) -> None:
        if default_ttl_seconds <= 0:
            msg = "default_ttl_seconds must be positive"
            raise ValueError(msg)
        self._redis = redis_client
        self._default_ttl_seconds = default_ttl_seconds
        self._memory: dict[str, _InMemoryEntry] = {}
        self._locks: dict[UUID, asyncio.Lock] = {}

    def _lock_for(self, investigation_id: UUID) -> asyncio.Lock:
        lock = self._locks.get(investigation_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[investigation_id] = lock
        return lock

    @staticmethod
    def _state_key(investigation_id: UUID) -> str:
        return f"wm:{investigation_id}:state"

    @staticmethod
    def _cache_key(investigation_id: UUID, query_key: str) -> str:
        cleaned = query_key.strip()
        if not cleaned or cleaned.startswith("wm:"):
            msg = f"Invalid query_key for working memory cache: {query_key!r}"
            raise ValueError(msg)
        return f"wm:{investigation_id}:cache:{cleaned}"

    async def _read_raw(self, redis_key: str, *, now: datetime) -> str | None:
        if self._redis is not None:
            raw = await self._redis.get(redis_key)
            if raw is None:
                return None
            return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)

        entry = self._memory.get(redis_key)
        if entry is None:
            return None
        if now >= entry.expires_at:
            self._memory.pop(redis_key, None)
            return None
        return entry.raw_json

    async def _write_raw(
        self,
        redis_key: str,
        payload: str,
        *,
        ttl_seconds: int,
        now: datetime,
    ) -> None:
        if ttl_seconds <= 0:
            msg = "ttl_seconds must be positive"
            raise ValueError(msg)
        if self._redis is not None:
            await self._redis.set(redis_key, payload, ex=ttl_seconds)
            return
        self._memory[redis_key] = _InMemoryEntry(
            raw_json=payload,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )

    async def _load_state_locked(
        self,
        investigation_id: UUID,
        *,
        now: datetime,
    ) -> dict[str, Any]:
        raw = await self._read_raw(self._state_key(investigation_id), now=now)
        if raw is None:
            return {"version": 0, "blackboard": {}, "entities": {}}
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return {"version": 0, "blackboard": {}, "entities": {}}
        parsed.setdefault("version", 0)
        parsed.setdefault("blackboard", {})
        parsed.setdefault("entities", {})
        return parsed

    async def _save_state_locked(
        self,
        investigation_id: UUID,
        state: dict[str, Any],
        *,
        ttl_seconds: int | None,
        now: datetime,
    ) -> None:
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        serialized = json.dumps(state, sort_keys=True, default=str)
        await self._write_raw(
            self._state_key(investigation_id),
            serialized,
            ttl_seconds=ttl,
            now=now,
        )

    async def get(
        self,
        investigation_id: UUID,
        key: str,
        *,
        now: datetime | None = None,
    ) -> Any | None:
        """Read a single blackboard key strictly scoped to `investigation_id`."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock_for(investigation_id):
            state = await self._load_state_locked(investigation_id, now=ts)
            return state["blackboard"].get(key)

    async def set(
        self,
        investigation_id: UUID,
        key: str,
        value: Any,
        *,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> None:
        """Set a single blackboard key atomically inside `investigation_id`."""
        await self.update_atomic(
            investigation_id,
            {key: value},
            ttl_seconds=ttl_seconds,
            now=now,
        )

    async def update_atomic(
        self,
        investigation_id: UUID,
        updates: Mapping[str, Any],
        *,
        expected_version: int | None = None,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> int:
        """Atomically merge `updates` into the blackboard with optional optimistic locking.

        Returns the new monotonically incremented blackboard version.
        """
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock_for(investigation_id):
            state = await self._load_state_locked(investigation_id, now=ts)
            current_version = int(state["version"])
            if expected_version is not None and current_version != expected_version:
                msg = (
                    f"WorkingMemory version conflict for {investigation_id}: "
                    f"expected {expected_version}, actual {current_version}"
                )
                raise WorkingMemoryConflictError(msg)

            state["blackboard"].update(dict(updates))
            new_version = current_version + 1
            state["version"] = new_version
            await self._save_state_locked(
                investigation_id,
                state,
                ttl_seconds=ttl_seconds,
                now=ts,
            )
            return new_version

    async def add_entity(
        self,
        investigation_id: UUID,
        *,
        entity_type: str,
        value: str,
        source_agent: str = "unknown",
        metadata: Mapping[str, Any] | None = None,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> ScratchpadEntity:
        """Upsert a deduplicated entity into the investigation's shared entity scratchpad."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        norm_type = entity_type.strip().lower()
        norm_val = value.strip()
        entity = ScratchpadEntity(
            entity_type=norm_type,
            value=norm_val,
            source_agent=source_agent,
            metadata=dict(metadata or {}),
            recorded_at=ts,
        )
        dedup_key = f"{norm_type}:{norm_val.lower()}"

        async with self._lock_for(investigation_id):
            state = await self._load_state_locked(investigation_id, now=ts)
            existing = state["entities"].get(dedup_key)
            if isinstance(existing, dict):
                merged_meta = {**existing.get("metadata", {}), **entity.metadata}
                entity = entity.model_copy(update={"metadata": merged_meta})
            state["entities"][dedup_key] = entity.model_dump(mode="json")
            state["version"] = int(state["version"]) + 1
            await self._save_state_locked(
                investigation_id,
                state,
                ttl_seconds=ttl_seconds,
                now=ts,
            )
        return entity

    async def list_entities(
        self,
        investigation_id: UUID,
        *,
        entity_type: str | None = None,
        now: datetime | None = None,
    ) -> list[ScratchpadEntity]:
        """List all entities in the investigation scratchpad, optionally filtered by type."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        type_filter = entity_type.strip().lower() if entity_type else None
        async with self._lock_for(investigation_id):
            state = await self._load_state_locked(investigation_id, now=ts)
            items = [
                ScratchpadEntity.model_validate(raw)
                for _, raw in sorted(state["entities"].items())
            ]
        if type_filter is not None:
            return [e for e in items if e.entity_type == type_filter]
        return items

    async def cache_query_result(
        self,
        investigation_id: UUID,
        query_key: str,
        result: Any,
        *,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> None:
        """Cache a deduplicated telemetry/enrichment query result within this investigation."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        key = self._cache_key(investigation_id, query_key)
        await self._write_raw(
            key,
            json.dumps(result, sort_keys=True, default=str),
            ttl_seconds=ttl,
            now=ts,
        )

    async def get_cached_query(
        self,
        investigation_id: UUID,
        query_key: str,
        *,
        now: datetime | None = None,
    ) -> Any | None:
        """Return a cached query result scoped strictly to `investigation_id`, or None."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        key = self._cache_key(investigation_id, query_key)
        raw = await self._read_raw(key, now=ts)
        return json.loads(raw) if raw is not None else None

    async def snapshot(
        self,
        investigation_id: UUID,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Return an isolated point-in-time snapshot of an investigation's working memory."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock_for(investigation_id):
            state = await self._load_state_locked(investigation_id, now=ts)
            return {
                "investigation_id": str(investigation_id),
                "version": int(state["version"]),
                "blackboard": dict(state["blackboard"]),
                "entities": [
                    raw for _, raw in sorted(state["entities"].items())
                ],
            }

    async def clear_investigation(self, investigation_id: UUID) -> int:
        """Delete all working memory keys belonging strictly to `investigation_id`."""
        prefix = f"wm:{investigation_id}:"
        async with self._lock_for(investigation_id):
            if self._redis is not None:
                keys: list[str] = []
                async for key in self._redis.scan_iter(match=f"{prefix}*"):
                    keys.append(key.decode("utf-8") if isinstance(key, bytes) else str(key))
                if keys:
                    await self._redis.delete(*keys)
                return len(keys)

            to_delete = [k for k in self._memory if k.startswith(prefix)]
            for key in to_delete:
                self._memory.pop(key, None)
            return len(to_delete)

    async def cleanup_expired(self, *, now: datetime | None = None) -> int:
        """Evict all expired in-memory working memory entries (Redis handles TTL natively)."""
        if self._redis is not None:
            return 0
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        expired = [k for k, entry in self._memory.items() if ts >= entry.expires_at]
        for key in expired:
            self._memory.pop(key, None)
        return len(expired)
