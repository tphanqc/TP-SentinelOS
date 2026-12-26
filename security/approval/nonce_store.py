"""Atomic single-use nonce store preventing ExecutionGrant replay attacks."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable


@runtime_checkable
class NonceStore(Protocol):
    """Protocol for atomic one-time execution grant nonce consumption."""

    async def consume(
        self,
        nonce: str,
        *,
        expires_at: datetime,
        now: datetime | None = None,
    ) -> bool:
        """Atomically mark `nonce` as used.

        Returns `True` on the first consumption, and `False` if already consumed.
        """
        ...

    async def is_consumed(self, nonce: str) -> bool:
        """Return True if `nonce` has already been consumed."""
        ...


class InMemoryNonceStore:
    """Concurrency-safe in-memory single-use nonce store with expired-entry pruning.

    Consumed nonces are retained past `expires_at + retention_buffer_seconds` so
    replaying a grant while it is unexpired is always rejected, and replaying it
    afterward is rejected by grant expiry validation.
    """

    def __init__(self, *, retention_buffer_seconds: int = 60) -> None:
        if retention_buffer_seconds < 0:
            msg = "retention_buffer_seconds cannot be negative"
            raise ValueError(msg)
        self._retention_buffer = timedelta(seconds=retention_buffer_seconds)
        self._used: dict[str, datetime] = {}
        self._lock = asyncio.Lock()

    def _prune_locked(self, now: datetime) -> None:
        expired_keys = [
            nonce
            for nonce, retain_until in self._used.items()
            if retain_until < now
        ]
        for key in expired_keys:
            self._used.pop(key, None)

    async def consume(
        self,
        nonce: str,
        *,
        expires_at: datetime,
        now: datetime | None = None,
    ) -> bool:
        """Atomically consume `nonce`; returns False on any duplicate or concurrent replay."""
        cleaned = nonce.strip()
        if len(cleaned) < 32:
            msg = "Execution grant nonce must be at least 32 characters"
            raise ValueError(msg)

        ts = now or datetime.now(UTC)
        async with self._lock:
            self._prune_locked(ts)
            if cleaned in self._used:
                return False
            self._used[cleaned] = expires_at + self._retention_buffer
            return True

    async def is_consumed(self, nonce: str) -> bool:
        """Return True if `nonce` is currently recorded as consumed."""
        async with self._lock:
            return nonce.strip() in self._used

    async def size(self) -> int:
        """Return the number of active tracked nonces."""
        async with self._lock:
            return len(self._used)
