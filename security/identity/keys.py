"""Ed25519 keypair rotation and public JWKS management for AgentTrust."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class KeyManagementError(RuntimeError):
    """Raised when a signing or verification key is missing, revoked, or expired."""


@dataclass
class Ed25519KeyRecord:
    """Metadata and key material for a single Ed25519 signing/verification keypair."""

    key_id: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    created_at: datetime
    active: bool = True
    retired_at: datetime | None = None
    revoked: bool = False


class Ed25519KeyManager:
    """Manages Ed25519 signing keys with zero-downtime rotation and immediate revocation."""

    def __init__(
        self,
        *,
        grace_window_seconds: int = 900,
        initial_key_id: str | None = None,
        now: datetime | None = None,
    ) -> None:
        if grace_window_seconds < 0:
            msg = "grace_window_seconds cannot be negative"
            raise ValueError(msg)
        self._grace_window_seconds = grace_window_seconds
        self._keys: dict[str, Ed25519KeyRecord] = {}
        self._active_key_id: str = ""
        self.rotate_key(key_id=initial_key_id, now=now)

    @property
    def active_key_id(self) -> str:
        """Return the currently active Ed25519 signing `kid`."""
        return self._active_key_id

    def rotate_key(
        self,
        *,
        key_id: str | None = None,
        now: datetime | None = None,
    ) -> str:
        """Generate a new active Ed25519 keypair and move the previous active key to grace."""
        ts = now or datetime.now(UTC)
        new_kid = key_id or f"trust-ed25519-{uuid4().hex[:12]}"
        if new_kid in self._keys:
            msg = f"Key ID already exists: {new_kid!r}"
            raise KeyManagementError(msg)

        if self._active_key_id and self._active_key_id in self._keys:
            prev = self._keys[self._active_key_id]
            prev.active = False
            prev.retired_at = ts

        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        self._keys[new_kid] = Ed25519KeyRecord(
            key_id=new_kid,
            private_key=priv,
            public_key=pub,
            created_at=ts,
            active=True,
        )
        self._active_key_id = new_kid
        return new_kid

    def revoke_key(self, key_id: str) -> None:
        """Immediately revoke `key_id` so all tokens signed by it fail verification."""
        record = self._keys.get(key_id)
        if record is None:
            msg = f"Unknown key_id: {key_id!r}"
            raise KeyManagementError(msg)
        record.revoked = True
        record.active = False

    def get_signing_key(self) -> tuple[str, Ed25519PrivateKey]:
        """Return `(kid, Ed25519PrivateKey)` for the active signing key."""
        record = self._keys.get(self._active_key_id)
        if record is None or not record.active or record.revoked:
            msg = "No active non-revoked signing key available"
            raise KeyManagementError(msg)
        return record.key_id, record.private_key

    def get_verification_key(
        self,
        key_id: str,
        *,
        now: datetime | None = None,
    ) -> Ed25519PublicKey:
        """Return the public key for `key_id` if active or within its retirement grace window."""
        record = self._keys.get(key_id)
        if record is None:
            msg = f"Unknown verification key_id: {key_id!r}"
            raise KeyManagementError(msg)
        if record.revoked:
            msg = f"Verification key_id has been revoked: {key_id!r}"
            raise KeyManagementError(msg)

        ts = now or datetime.now(UTC)
        if not record.active and record.retired_at is not None:
            grace_deadline = record.retired_at + timedelta(seconds=self._grace_window_seconds)
            if ts > grace_deadline:
                msg = f"Retired verification key_id past grace window: {key_id!r}"
                raise KeyManagementError(msg)
        return record.public_key

    def public_jwks(self, *, now: datetime | None = None) -> list[dict[str, str]]:
        """Export non-revoked public Ed25519 keys in JWK (OKP) format (zero private material)."""
        ts = now or datetime.now(UTC)
        jwks: list[dict[str, str]] = []
        for kid, record in sorted(self._keys.items()):
            if record.revoked:
                continue
            if not record.active and record.retired_at is not None:
                grace_deadline = record.retired_at + timedelta(seconds=self._grace_window_seconds)
                if ts > grace_deadline:
                    continue
            raw_pub = record.public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            x_b64 = base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii")
            jwks.append(
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "use": "sig",
                    "kid": kid,
                    "x": x_b64,
                }
            )
        return jwks
