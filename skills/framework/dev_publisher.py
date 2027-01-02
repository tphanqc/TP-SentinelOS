"""Public Ed25519 verification key for built-in platform dev skill packages.

Only the public verification key is stored here; signing private keys are NEVER
committed to source control.
"""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from skills.framework.signing import TrustedPublisherKeyring

DEV_PUBLISHER_KEY_ID = "sentinel-dev-publisher-2026"
DEV_PUBLISHER_PUBLIC_KEY_B64 = "YHo6vsV7sKXEbBkFAqOd5MiIctbLuSAvbUk1bRuhvzU="


def get_dev_publisher_public_key() -> Ed25519PublicKey:
    """Return the Ed25519 public key used to verify signed built-in skill packages."""
    raw = base64.b64decode(DEV_PUBLISHER_PUBLIC_KEY_B64)
    return Ed25519PublicKey.from_public_bytes(raw)


def build_dev_publisher_keyring() -> TrustedPublisherKeyring:
    """Return a `TrustedPublisherKeyring` preloaded with the platform dev public key."""
    keyring = TrustedPublisherKeyring()
    keyring.register_public_key(DEV_PUBLISHER_KEY_ID, get_dev_publisher_public_key())
    return keyring
