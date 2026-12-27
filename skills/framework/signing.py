"""Ed25519 detached provenance signing and SHA-256 file-tree verification for skill packages.

Architectural invariants:
- Hardcoded Ed25519 signatures exclusively (no algorithm agility footguns).
- `lab` and `prod` profiles unconditionally require valid publisher signatures.
- Rejects symlinks, path traversal (`..`), modified files, missing files, and
  unlisted/extra injected files in the skill package directory.
"""

from __future__ import annotations

import base64
import hmac
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.configuration.settings import EnvironmentProfile
from core.schemas.evidence import (
    canonical_json_bytes,
    compute_sha256,
    ensure_utc_datetime,
    validate_sha256_digest,
)
from skills.framework.manifest import load_skill_manifest

MANIFEST_FILENAME = "skill.yaml"
PROVENANCE_FILENAME = "provenance.json"
SIGNATURE_FILENAME = "provenance.sig"

_EXCLUDED_FILENAMES: frozenset[str] = frozenset(
    {
        PROVENANCE_FILENAME,
        SIGNATURE_FILENAME,
        ".DS_Store",
    }
)
_EXCLUDED_DIR_NAMES: frozenset[str] = frozenset({"__pycache__", ".pytest_cache"})


class SkillProvenanceError(PermissionError):
    """Base error raised when skill package provenance or signature verification fails."""


class SkillSignatureError(SkillProvenanceError):
    """Raised when a skill package is unsigned, uses an untrusted/revoked key, or bad signature."""


class SkillTamperError(SkillProvenanceError):
    """Raised when skill package files were modified, deleted, or injected after signing."""


class UnsafePackagePathError(SkillProvenanceError):
    """Raised when a skill package contains symlinks, absolute paths, or traversal segments."""


class ProvenanceFileEntry(BaseModel):
    """Content-addressed SHA-256 record for a single file inside a skill package."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relative_path: str = Field(min_length=1, max_length=512)
    sha256: str

    @field_validator("relative_path")
    @classmethod
    def _validate_relative_path(cls, value: str) -> str:
        cleaned = value.strip()
        if (
            not cleaned
            or cleaned.startswith(("/", "\\"))
            or "\\" in cleaned
            or ".." in cleaned.split("/")
        ):
            msg = f"Unsafe relative_path in skill provenance: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("sha256")
    @classmethod
    def _validate_hash(cls, value: str) -> str:
        return validate_sha256_digest(value)


class SkillProvenance(BaseModel):
    """Signed SHA-256 file-tree provenance manifest (`provenance.json`)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "1.0"
    skill_name: str = Field(min_length=1, max_length=64)
    skill_version: str = Field(min_length=1, max_length=32)
    key_id: str = Field(min_length=1, max_length=128)
    built_at: datetime
    files: tuple[ProvenanceFileEntry, ...] = Field(min_length=1)

    @field_validator("built_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    def canonical_bytes(self) -> bytes:
        """Return deterministic canonical JSON bytes covered by `provenance.sig`."""
        return canonical_json_bytes(self.model_dump(mode="json"))


class ProvenanceVerificationResult(BaseModel):
    """Structured result returned by `verify_skill_package()`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    skill_name: str
    skill_version: str
    key_id: str | None = None
    signed: bool
    verified_files: int = Field(ge=0)
    reasons: tuple[str, ...] = ()


class TrustedPublisherKeyring:
    """Registry of trusted Ed25519 publisher verification keys with revocation support."""

    def __init__(self) -> None:
        self._keys: dict[str, Ed25519PublicKey] = {}
        self._revoked: set[str] = set()

    def register_public_key(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        """Register a trusted Ed25519 publisher public key under `key_id`."""
        cleaned = key_id.strip()
        if not cleaned:
            msg = "key_id cannot be blank"
            raise ValueError(msg)
        self._keys[cleaned] = public_key
        self._revoked.discard(cleaned)

    def generate_publisher_keypair(
        self,
        key_id: str,
    ) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
        """Generate a fresh Ed25519 publisher keypair and register its public key."""
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        self.register_public_key(key_id, public_key)
        return private_key, public_key

    def revoke_key(self, key_id: str) -> None:
        """Immediately revoke a publisher key so all packages signed by it fail verification."""
        self._revoked.add(key_id.strip())

    def get_public_key(self, key_id: str) -> Ed25519PublicKey:
        """Return trusted non-revoked Ed25519 public key or raise `SkillSignatureError`."""
        cleaned = key_id.strip()
        if cleaned in self._revoked:
            msg = f"Publisher signing key has been revoked: {cleaned!r}"
            raise SkillSignatureError(msg)
        key = self._keys.get(cleaned)
        if key is None:
            msg = f"Untrusted or unknown publisher key_id: {cleaned!r}"
            raise SkillSignatureError(msg)
        return key


def _encode_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_b64url(text: str) -> bytes:
    cleaned = text.strip()
    padding = "=" * (-len(cleaned) % 4)
    return base64.urlsafe_b64decode(cleaned + padding)


def collect_skill_tree_hashes(skill_dir: Path) -> tuple[ProvenanceFileEntry, ...]:
    """Walk `skill_dir`, reject symlinks/path escapes, and return sorted SHA-256 file entries."""
    if not skill_dir.exists() or not skill_dir.is_dir():
        msg = f"Skill package directory does not exist: {skill_dir}"
        raise SkillProvenanceError(msg)

    root_resolved = skill_dir.resolve()
    entries: list[ProvenanceFileEntry] = []

    for candidate in sorted(skill_dir.rglob("*")):
        rel_parts = candidate.relative_to(skill_dir).parts
        if any(part in _EXCLUDED_DIR_NAMES for part in rel_parts):
            continue
        if candidate.is_symlink():
            rel_sym = candidate.relative_to(skill_dir)
            msg = f"Symlinks are forbidden inside skill packages: {rel_sym}"
            raise UnsafePackagePathError(msg)
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            msg = f"Path escapes skill package root: {candidate}"
            raise UnsafePackagePathError(msg) from exc

        if candidate.is_dir():
            continue
        if candidate.name in _EXCLUDED_FILENAMES or candidate.suffix == ".pyc":
            continue

        rel_posix = candidate.relative_to(skill_dir).as_posix()
        digest = compute_sha256(candidate.read_bytes())
        entries.append(ProvenanceFileEntry(relative_path=rel_posix, sha256=digest))

    entries.sort(key=lambda e: e.relative_path)
    return tuple(entries)


def sign_skill_package(
    skill_dir: Path,
    *,
    key_id: str,
    private_key: Ed25519PrivateKey,
    built_at: datetime | None = None,
) -> tuple[SkillProvenance, str]:
    """Validate `skill.yaml`, hash all package files, and write `provenance.json` + `.sig`."""
    manifest_path = skill_dir / MANIFEST_FILENAME
    if not manifest_path.exists():
        msg = f"Missing {MANIFEST_FILENAME} in {skill_dir}"
        raise SkillProvenanceError(msg)

    manifest = load_skill_manifest(manifest_path)
    entries = collect_skill_tree_hashes(skill_dir)
    if not entries:
        msg = f"Skill package directory is empty: {skill_dir}"
        raise SkillProvenanceError(msg)

    ts = (built_at or datetime.now(UTC)).astimezone(UTC)
    provenance = SkillProvenance(
        skill_name=manifest.name,
        skill_version=manifest.version,
        key_id=key_id.strip(),
        built_at=ts,
        files=entries,
    )
    canonical = provenance.canonical_bytes()
    signature_b64 = _encode_b64url(private_key.sign(canonical))

    (skill_dir / PROVENANCE_FILENAME).write_bytes(canonical)
    (skill_dir / SIGNATURE_FILENAME).write_text(signature_b64 + "\n", encoding="utf-8")
    return provenance, signature_b64


def verify_skill_package(
    skill_dir: Path,
    *,
    keyring: TrustedPublisherKeyring,
    env: EnvironmentProfile = "prod",
    require_signature: bool | None = None,
) -> ProvenanceVerificationResult:
    """Verify Ed25519 detached signature and SHA-256 file-tree provenance of a skill package.

    Profile invariant:
    - In `lab` and `prod` profiles, signature verification is unconditionally required
      even if `require_signature=False` is passed by a caller.
    """
    must_verify_sig = True if env in {"lab", "prod"} else (
        True if require_signature is None else require_signature
    )

    manifest_path = skill_dir / MANIFEST_FILENAME
    if not manifest_path.exists():
        msg = f"Skill package missing required {MANIFEST_FILENAME}: {skill_dir}"
        raise SkillProvenanceError(msg)
    manifest = load_skill_manifest(manifest_path)

    # Always walk the tree to catch symlinks or unsafe paths even in dev unsigned mode
    actual_entries = collect_skill_tree_hashes(skill_dir)
    actual_map = {e.relative_path: e.sha256 for e in actual_entries}

    prov_path = skill_dir / PROVENANCE_FILENAME
    sig_path = skill_dir / SIGNATURE_FILENAME

    if not prov_path.exists() or not sig_path.exists():
        if must_verify_sig:
            msg = (
                f"Unsigned skill package '{manifest.name}' rejected in '{env}' profile "
                f"(missing {PROVENANCE_FILENAME} or {SIGNATURE_FILENAME})"
            )
            raise SkillSignatureError(msg)
        return ProvenanceVerificationResult(
            valid=True,
            skill_name=manifest.name,
            skill_version=manifest.version,
            key_id=None,
            signed=False,
            verified_files=len(actual_entries),
            reasons=(f"Unsigned skill accepted in '{env}' profile with require_signature=False",),
        )

    if prov_path.is_symlink() or sig_path.is_symlink():
        msg = "Symlinked provenance or signature file is forbidden"
        raise UnsafePackagePathError(msg)

    raw_prov_bytes = prov_path.read_bytes()
    try:
        provenance = SkillProvenance.model_validate_json(raw_prov_bytes)
    except Exception as exc:
        msg = f"Invalid {PROVENANCE_FILENAME} in skill '{manifest.name}': {exc}"
        raise SkillTamperError(msg) from exc

    public_key = keyring.get_public_key(provenance.key_id)
    try:
        sig_bytes = _decode_b64url(sig_path.read_text(encoding="utf-8"))
        # Verify signature against the exact bytes on disk AND canonical serialization
        public_key.verify(sig_bytes, raw_prov_bytes)
        public_key.verify(sig_bytes, provenance.canonical_bytes())
    except (InvalidSignature, ValueError) as exc:
        msg = f"Invalid Ed25519 provenance signature for skill '{manifest.name}'"
        raise SkillSignatureError(msg) from exc

    if provenance.skill_name != manifest.name or provenance.skill_version != manifest.version:
        msg = (
            f"Provenance metadata ({provenance.skill_name}@{provenance.skill_version}) "
            f"does not match manifest ({manifest.name}@{manifest.version})"
        )
        raise SkillTamperError(msg)

    expected_map = {e.relative_path: e.sha256 for e in provenance.files}
    if MANIFEST_FILENAME not in expected_map:
        msg = f"Provenance manifest must cover {MANIFEST_FILENAME}"
        raise SkillTamperError(msg)

    missing_files = sorted(set(expected_map) - set(actual_map))
    if missing_files:
        msg = f"Skill package missing signed file(s): {', '.join(missing_files)}"
        raise SkillTamperError(msg)

    extra_files = sorted(set(actual_map) - set(expected_map))
    if extra_files:
        msg = f"Skill package contains unlisted/injected file(s): {', '.join(extra_files)}"
        raise SkillTamperError(msg)

    for rel_path, expected_hash in expected_map.items():
        if not hmac.compare_digest(actual_map[rel_path], expected_hash):
            msg = f"SHA-256 tamper detected in skill file '{rel_path}'"
            raise SkillTamperError(msg)

    return ProvenanceVerificationResult(
        valid=True,
        skill_name=manifest.name,
        skill_version=manifest.version,
        key_id=provenance.key_id,
        signed=True,
        verified_files=len(actual_entries),
        reasons=(
            f"Verified Ed25519 signature ({provenance.key_id}) and {len(actual_entries)} files",
        ),
    )
