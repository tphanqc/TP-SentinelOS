"""Governed Hybrid RAG: pluggable embeddings, pgvector/SQLite store, and RRF retriever."""

from intelligence.rag.embeddings import (
    DEFAULT_RAG_EMBEDDING_DIM,
    DeterministicHashEmbeddingProvider,
    EmbeddingProvider,
    EmbeddingProviderError,
    OpenAICompatibleEmbeddingProvider,
    l2_normalize,
)
from intelligence.rag.retriever import (
    HybridRetriever,
    HybridSearchWeights,
    RetrievalScope,
    RetrievedChunk,
    extract_ioc_tokens,
)
from intelligence.rag.store import (
    CitationAnchor,
    DocumentSectionChunk,
    RAGChunk,
    RAGVectorStore,
    chunk_document,
    make_chunk_id,
)

__all__ = [
    "DEFAULT_RAG_EMBEDDING_DIM",
    "CitationAnchor",
    "DeterministicHashEmbeddingProvider",
    "DocumentSectionChunk",
    "EmbeddingProvider",
    "EmbeddingProviderError",
    "HybridRetriever",
    "HybridSearchWeights",
    "OpenAICompatibleEmbeddingProvider",
    "RAGChunk",
    "RAGVectorStore",
    "RetrievalScope",
    "RetrievedChunk",
    "chunk_document",
    "extract_ioc_tokens",
    "l2_normalize",
    "make_chunk_id",
]
