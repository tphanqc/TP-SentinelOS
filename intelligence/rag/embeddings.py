"""Pluggable EmbeddingProvider interface with offline hash and OpenAI-compatible adapters."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from typing import Protocol, runtime_checkable

import httpx
from pydantic import SecretStr

DEFAULT_RAG_EMBEDDING_DIM = 384

_TOKEN_RE = re.compile(r"[a-z0-9_.:/-]{2,}")
_IOC_TOKEN_RE = re.compile(
    r"(?i)(?:\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|\bcve-\d{4}-\d{4,7}\b"
    r"|\b[0-9a-f]{32,64}\b)"
)


class EmbeddingProviderError(RuntimeError):
    """Raised when an embedding provider fails or returns invalid vector dimensions."""


@runtime_checkable
class EmbeddingProvider(Protocol):
    """Unified async embedding provider protocol for local, ONNX, or API embeddings."""

    @property
    def dimensions(self) -> int:
        """Return fixed output embedding vector length."""
        ...

    @property
    def model_id(self) -> str:
        """Return stable model identifier recorded alongside indexed chunks."""
        ...

    async def embed(self, text: str) -> tuple[float, ...]:
        """Compute an L2-normalized embedding vector for a single text string."""
        ...

    async def embed_batch(self, texts: Sequence[str]) -> list[tuple[float, ...]]:
        """Compute L2-normalized embedding vectors for a batch of text strings."""
        ...


def l2_normalize(values: Sequence[float]) -> tuple[float, ...]:
    """Return an L2-normalized tuple of floats (zero vector preserved if norm is 0)."""
    norm = math.sqrt(sum(v * v for v in values))
    if norm == 0.0:
        return tuple(0.0 for _ in values)
    return tuple(v / norm for v in values)


class DeterministicHashEmbeddingProvider:
    """Zero-network deterministic feature-hashing embedder for offline tests and air-gapped runs."""

    def __init__(
        self,
        *,
        dimensions: int = DEFAULT_RAG_EMBEDDING_DIM,
        model_id: str = "sentinel-hash-embed-v1",
    ) -> None:
        if dimensions <= 0:
            msg = "dimensions must be positive"
            raise ValueError(msg)
        self._dimensions = dimensions
        self._model_id = model_id

    @property
    def dimensions(self) -> int:
        return self._dimensions

    @property
    def model_id(self) -> str:
        return self._model_id

    def embed_sync(self, text: str) -> tuple[float, ...]:
        """Synchronously compute a deterministic L2-normalized embedding vector."""
        vec = [0.0] * self._dimensions
        lowered = text.lower()
        tokens = _TOKEN_RE.findall(lowered)

        features: list[tuple[str, float]] = []
        for tok in tokens:
            features.append((f"tok:{tok}", 2.0))
            if len(tok) >= 4:
                for idx in range(len(tok) - 2):
                    features.append((f"tri:{tok[idx:idx + 3]}", 0.5))

        for ioc in _IOC_TOKEN_RE.findall(lowered):
            features.append((f"ioc:{ioc}", 3.5))

        for feat, weight in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            bucket = int.from_bytes(digest[:4], "big") % self._dimensions
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[bucket] += sign * weight

        return l2_normalize(vec)

    async def embed(self, text: str) -> tuple[float, ...]:
        return self.embed_sync(text)

    async def embed_batch(self, texts: Sequence[str]) -> list[tuple[float, ...]]:
        return [self.embed_sync(t) for t in texts]


class OpenAICompatibleEmbeddingProvider:
    """Async HTTP embedding adapter compatible with OpenAI, Ollama, vLLM, and local ONNX servers."""

    def __init__(
        self,
        *,
        base_url: str,
        model_id: str,
        dimensions: int = DEFAULT_RAG_EMBEDDING_DIM,
        api_key: str | SecretStr | None = None,
        timeout_seconds: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        cleaned = base_url.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            msg = "base_url must use http:// or https:// scheme"
            raise ValueError(msg)
        if dimensions <= 0:
            msg = "dimensions must be positive"
            raise ValueError(msg)

        self._base_url = cleaned
        self._model_id = model_id.strip()
        self._dimensions = dimensions
        self._api_key = (
            api_key
            if isinstance(api_key, SecretStr)
            else (SecretStr(api_key) if api_key else None)
        )
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def dimensions(self) -> int:
        return self._dimensions

    @property
    def model_id(self) -> str:
        return self._model_id

    async def embed(self, text: str) -> tuple[float, ...]:
        results = await self.embed_batch([text])
        return results[0]

    async def embed_batch(self, texts: Sequence[str]) -> list[tuple[float, ...]]:
        if not texts:
            return []

        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._api_key is not None:
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"

        payload = {"model": self._model_id, "input": list(texts)}
        url = f"{self._base_url}/embeddings"

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=self._timeout_seconds,
            ) as client:
                response = await client.post(url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            msg = f"Embedding provider transport error: {type(exc).__name__}"
            raise EmbeddingProviderError(msg) from exc

        if response.status_code != 200:
            msg = f"Embedding provider returned HTTP {response.status_code}"
            raise EmbeddingProviderError(msg)

        try:
            body = response.json()
        except ValueError as exc:
            msg = "Embedding provider returned malformed JSON"
            raise EmbeddingProviderError(msg) from exc

        raw_data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(raw_data, list) or len(raw_data) != len(texts):
            msg = "Embedding provider response 'data' length mismatch"
            raise EmbeddingProviderError(msg)

        ordered = sorted(
            raw_data,
            key=lambda item: int(item.get("index", 0)) if isinstance(item, dict) else 0,
        )
        vectors: list[tuple[float, ...]] = []
        for item in ordered:
            raw_emb = item.get("embedding") if isinstance(item, dict) else None
            if not isinstance(raw_emb, list) or len(raw_emb) != self._dimensions:
                msg = (
                    f"Embedding dimension mismatch: expected {self._dimensions}, "
                    f"got {len(raw_emb) if isinstance(raw_emb, list) else 'invalid'}"
                )
                raise EmbeddingProviderError(msg)
            vectors.append(l2_normalize([float(v) for v in raw_emb]))
        return vectors
