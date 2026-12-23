"""Content-addressed SHA-256 EvidenceStore with tamper detection and pluggable backends."""

from __future__ import annotations

import hmac
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from core.schemas.evidence import (
    DataClassification,
    EvidenceRecord,
    compute_sha256,
    validate_sha256_digest,
)


class EvidenceIntegrityError(RuntimeError):
    """Raised when retrieved evidence bytes do not match their SHA-256 content digest."""


class EvidenceNotFoundError(LookupError):
    """Raised when an evidence digest does not exist in the EvidenceStore."""


@dataclass(frozen=True)
class EvidenceArtifact:
    """Verified evidence provenance record paired with its raw artifact bytes."""

    record: EvidenceRecord
    content: bytes


class EvidenceBlobBackend(Protocol):
    """Storage backend interface for raw content-addressed evidence blobs and metadata."""

    def put_object(self, digest: str, content: bytes, record: EvidenceRecord) -> None: ...

    def get_object(self, digest: str) -> tuple[bytes, EvidenceRecord]: ...

    def exists(self, digest: str) -> bool: ...

    def list_records(self) -> list[EvidenceRecord]: ...


class InMemoryBlobBackend:
    """In-memory evidence blob backend for deterministic offline testing."""

    def __init__(self) -> None:
        self._blobs: dict[str, bytes] = {}
        self._records: dict[str, EvidenceRecord] = {}

    def put_object(self, digest: str, content: bytes, record: EvidenceRecord) -> None:
        if digest not in self._blobs:
            self._blobs[digest] = content
            self._records[digest] = record

    def get_object(self, digest: str) -> tuple[bytes, EvidenceRecord]:
        if digest not in self._blobs or digest not in self._records:
            msg = f"Evidence digest not found: {digest}"
            raise EvidenceNotFoundError(msg)
        return self._blobs[digest], self._records[digest]

    def exists(self, digest: str) -> bool:
        return digest in self._blobs and digest in self._records

    def list_records(self) -> list[EvidenceRecord]:
        return list(self._records.values())


class LocalFilesystemBlobBackend:
    """Content-addressed local filesystem backend with atomic writes and fan-out layout."""

    def __init__(self, root_dir: Path) -> None:
        self._root = root_dir.resolve()
        self._objects_dir = self._root / "objects"
        self._meta_dir = self._root / "metadata"
        self._objects_dir.mkdir(parents=True, exist_ok=True)
        self._meta_dir.mkdir(parents=True, exist_ok=True)

    def _paths_for(self, digest: str) -> tuple[Path, Path]:
        clean = validate_sha256_digest(digest)
        hex_part = clean.split(":", 1)[1]
        shard = hex_part[:2]
        blob_path = (self._objects_dir / shard / f"{hex_part}.blob").resolve()
        meta_path = (self._meta_dir / shard / f"{hex_part}.json").resolve()
        if self._root not in blob_path.parents or self._root not in meta_path.parents:
            msg = f"Resolved evidence path escapes root directory for digest: {digest}"
            raise EvidenceIntegrityError(msg)
        return blob_path, meta_path

    def _atomic_write(self, target: Path, data: bytes) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-ev-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, target)
        except Exception:
            if Path(tmp_name).exists():
                Path(tmp_name).unlink()
            raise

    def put_object(self, digest: str, content: bytes, record: EvidenceRecord) -> None:
        blob_path, meta_path = self._paths_for(digest)
        if blob_path.is_file() and meta_path.is_file():
            return
        self._atomic_write(blob_path, content)
        meta_bytes = json.dumps(record.model_dump(mode="json"), sort_keys=True).encode("utf-8")
        self._atomic_write(meta_path, meta_bytes)

    def get_object(self, digest: str) -> tuple[bytes, EvidenceRecord]:
        blob_path, meta_path = self._paths_for(digest)
        if not blob_path.is_file() or not meta_path.is_file():
            msg = f"Evidence digest not found: {digest}"
            raise EvidenceNotFoundError(msg)
        raw_bytes = blob_path.read_bytes()
        record = EvidenceRecord.model_validate_json(meta_path.read_text(encoding="utf-8"))
        return raw_bytes, record

    def exists(self, digest: str) -> bool:
        blob_path, meta_path = self._paths_for(digest)
        return blob_path.is_file() and meta_path.is_file()

    def list_records(self) -> list[EvidenceRecord]:
        records: list[EvidenceRecord] = []
        for meta_file in sorted(self._meta_dir.rglob("*.json")):
            records.append(EvidenceRecord.model_validate_json(meta_file.read_text(encoding="utf-8")))
        return records


class _S3ClientLike(Protocol):
    def put_object(self, *, Bucket: str, Key: str, Body: bytes) -> Any: ...  # noqa: N803

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]: ...  # noqa: N803


class S3CompatibleBlobBackend:
    """Adapter for S3/MinIO-compatible object stores using content-addressed object keys."""

    def __init__(self, client: _S3ClientLike, bucket: str, *, prefix: str = "evidence") -> None:
        self._client = client
        self._bucket = bucket
        self._prefix = prefix.strip("/")
        self._index: dict[str, EvidenceRecord] = {}

    def _blob_key(self, digest: str) -> str:
        hex_part = validate_sha256_digest(digest).split(":", 1)[1]
        return f"{self._prefix}/objects/{hex_part[:2]}/{hex_part}.blob"

    def _meta_key(self, digest: str) -> str:
        hex_part = validate_sha256_digest(digest).split(":", 1)[1]
        return f"{self._prefix}/metadata/{hex_part[:2]}/{hex_part}.json"

    def put_object(self, digest: str, content: bytes, record: EvidenceRecord) -> None:
        if digest in self._index:
            return
        self._client.put_object(Bucket=self._bucket, Key=self._blob_key(digest), Body=content)
        meta_bytes = json.dumps(record.model_dump(mode="json"), sort_keys=True).encode("utf-8")
        self._client.put_object(Bucket=self._bucket, Key=self._meta_key(digest), Body=meta_bytes)
        self._index[digest] = record

    def get_object(self, digest: str) -> tuple[bytes, EvidenceRecord]:
        try:
            blob_resp = self._client.get_object(Bucket=self._bucket, Key=self._blob_key(digest))
            meta_resp = self._client.get_object(Bucket=self._bucket, Key=self._meta_key(digest))
        except KeyError as exc:
            msg = f"Evidence digest not found in S3 backend: {digest}"
            raise EvidenceNotFoundError(msg) from exc

        body = blob_resp["Body"]
        raw_bytes: bytes = body.read() if hasattr(body, "read") else bytes(body)
        meta_body = meta_resp["Body"]
        meta_raw: bytes = meta_body.read() if hasattr(meta_body, "read") else bytes(meta_body)
        record = EvidenceRecord.model_validate_json(meta_raw.decode("utf-8"))
        return raw_bytes, record

    def exists(self, digest: str) -> bool:
        return digest in self._index

    def list_records(self) -> list[EvidenceRecord]:
        return list(self._index.values())


class EvidenceStore:
    """Content-addressed evidence archive guaranteeing SHA-256 integrity on every read."""

    def __init__(self, backend: EvidenceBlobBackend | None = None) -> None:
        self._backend: EvidenceBlobBackend = (
            backend if backend is not None else InMemoryBlobBackend()
        )

    def put(
        self,
        payload: bytes | str,
        *,
        investigation_id: UUID,
        source_tool: str,
        collected_by: str,
        content_type: str = "application/octet-stream",
        classification: DataClassification = "internal",
        metadata: dict[str, Any] | None = None,
        collected_at: datetime | None = None,
    ) -> EvidenceRecord:
        """Archive raw evidence bytes keyed by SHA-256 digest with provenance metadata."""
        raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
        digest = compute_sha256(raw_bytes)

        if self._backend.exists(digest):
            existing_artifact = self.get(digest)
            return existing_artifact.record

        record = EvidenceRecord(
            digest=digest,
            investigation_id=investigation_id,
            content_type=content_type,
            byte_size=len(raw_bytes),
            source_tool=source_tool,
            collected_by=collected_by,
            classification=classification,
            collected_at=collected_at or datetime.now(UTC),
            metadata=metadata or {},
        )
        self._backend.put_object(digest, raw_bytes, record)
        return record

    def get(self, digest: str) -> EvidenceArtifact:
        """Retrieve evidence bytes and verify SHA-256 integrity in constant time.

        Raises `EvidenceIntegrityError` if the stored payload was tampered with or
        truncated, or if metadata does not match the requested digest.
        """
        clean_digest = validate_sha256_digest(digest)
        raw_bytes, record = self._backend.get_object(clean_digest)

        actual_digest = compute_sha256(raw_bytes)
        if not hmac.compare_digest(actual_digest, clean_digest):
            msg = (
                f"Evidence integrity mismatch for {clean_digest}: "
                f"actual payload hash is {actual_digest}"
            )
            raise EvidenceIntegrityError(msg)

        if not hmac.compare_digest(record.digest, clean_digest) or not record.verify_payload(
            raw_bytes
        ):
            msg = f"Evidence metadata integrity mismatch for {clean_digest}"
            raise EvidenceIntegrityError(msg)

        return EvidenceArtifact(record=record, content=raw_bytes)

    def exists(self, digest: str) -> bool:
        """Return True if `digest` is a valid SHA-256 digest present in the store."""
        clean_digest = validate_sha256_digest(digest)
        return self._backend.exists(clean_digest)

    def list_for_investigation(self, investigation_id: UUID) -> list[EvidenceRecord]:
        """List all archived evidence records belonging to `investigation_id`."""
        return sorted(
            [
                rec
                for rec in self._backend.list_records()
                if rec.investigation_id == investigation_id
            ],
            key=lambda r: r.collected_at,
        )

    def verify_all(self) -> dict[str, bool]:
        """Audit every archived artifact, returning `{digest: True}` or raising on tampering."""
        results: dict[str, bool] = {}
        for rec in self._backend.list_records():
            self.get(rec.digest)
            results[rec.digest] = True
        return results
