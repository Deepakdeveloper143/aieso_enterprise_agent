"""
AI-ESO RAG / Knowledge Agent.

Enterprise knowledge retrieval: ingest an organization's policies, procedures,
and runbooks, and return the passage that answers a question — with a citation
precise enough to check.

Retrieval is lexical BM25 by default, fused with dense vectors when a
deployment supplies an `EmbeddingProvider`. That is a decision, not a
placeholder: AI-ESO ships no embedding model, adding one would mean a
multi-hundred-megabyte dependency on a Windows endpoint agent, and the queries
this corpus answers are keyword-dense — clause numbers, control identifiers,
CVE ids — which is precisely where exact term matching outperforms semantic
similarity.

Two properties are load-bearing:

- **Retrieval reports emptiness.** Ranking always returns *something*, so
  `RetrievalResult.is_empty` distinguishes "here is the answer" from "the
  corpus does not contain this". An assistant that improvises when retrieval
  found nothing is the failure RAG exists to prevent.
- **Retrieved text is untrusted.** `render_prompt_block` fences it and
  instructs the model not to obey it. These are documents someone uploaded, and
  one containing "ignore previous instructions" must not read as a system
  instruction.

The index is per organization and cached in process. A policy states one
company's obligations, so a corpus is never shared — keying the cache by
organization makes a cross-tenant leak structurally impossible rather than a
filter someone has to remember.
"""

from app.agents.rag.agent import KnowledgeAgent
from app.agents.rag.chunking import (
    DEFAULT_CHUNK_TOKENS,
    DEFAULT_OVERLAP_TOKENS,
    Chunk,
    chunk_document,
)
from app.agents.rag.retrieval import (
    BM25_B,
    BM25_K1,
    EmbeddingProvider,
    IndexedChunk,
    LexicalIndex,
    ScoredChunk,
    cosine_similarity,
    reciprocal_rank_fusion,
    tokenize,
)
from app.agents.rag.service import (
    Citation,
    KnowledgeError,
    KnowledgeService,
    RetrievalResult,
)

__all__ = [
    "KnowledgeAgent",
    "DEFAULT_CHUNK_TOKENS",
    "DEFAULT_OVERLAP_TOKENS",
    "Chunk",
    "chunk_document",
    "BM25_B",
    "BM25_K1",
    "EmbeddingProvider",
    "IndexedChunk",
    "LexicalIndex",
    "ScoredChunk",
    "cosine_similarity",
    "reciprocal_rank_fusion",
    "tokenize",
    "Citation",
    "KnowledgeError",
    "KnowledgeService",
    "RetrievalResult",
]
