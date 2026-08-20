from __future__ import annotations

import logging
import math
import re
import threading
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Retrieval.
#
# Lexical BM25, with an optional dense provider fused in when a deployment
# supplies one.
#
# BM25 rather than embeddings as the default is a deliberate choice, not a
# placeholder. AI-ESO ships no embedding model, and adding one would mean a
# multi-hundred-megabyte dependency on a Windows endpoint agent. It would also
# not obviously help: the questions this corpus answers are keyword-dense —
# clause numbers, control identifiers, product names, "MFA", "CVE-2021-34527" —
# and exact term matching is a genuine strength on exactly that shape of query,
# where a dense model is prone to retrieving something semantically adjacent but
# textually wrong.
#
# Where a deployment does have an embedding provider, `HybridRetriever` fuses
# both rankings, so the dense signal is additive rather than a replacement.
# ----------------------------------------------------------------------

# BM25 parameters. k1 controls how quickly term frequency saturates; b controls
# how much document length is penalized. These are the standard values and are
# exposed rather than inlined so a deployment with unusual documents can tune
# them without editing the scorer.
BM25_K1 = 1.5
BM25_B = 0.75

# Internal punctuation is kept so identifiers survive intact; a trailing run of
# it is not, because the token must be the same whether the identifier ends a
# sentence or sits mid-clause. Without the trailing guard, "AIESO-EP-001." and
# "AIESO-EP-001" are different terms and a query matches only one of them.
_TOKEN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._\-]*[A-Za-z0-9])?")

# Words carrying no retrieval signal. Deliberately short: an aggressive list
# removes terms that matter in this domain — "not", "all", "no" invert the
# meaning of a policy clause, and dropping them makes two opposite requirements
# retrieve identically.
_STOPWORDS: frozenset[str] = frozenset(
    """
    a an and are as at be by for from has have in into is it its of on or that
    the their there these this to was were will with
    """.split()
)


def tokenize(text: str) -> list[str]:
    """
    Split text into comparable terms.

    Identifiers are preserved intact — `CVE-2021-34527`, `AIESO-EP-001`,
    `164.312(a)` — because they are the highest-signal tokens in this corpus
    and a tokenizer that shatters them on punctuation destroys the one thing a
    lexical index is best at.
    """
    return [
        token.lower()
        for token in _TOKEN.findall(text or "")
        if token.lower() not in _STOPWORDS and len(token) > 1
    ]


@dataclass
class IndexedChunk:
    """One passage as the index holds it."""

    chunk_id: str
    document_id: str
    content: str
    section: Optional[str] = None
    title: str = ""
    tokens: list[str] = field(default_factory=list)
    term_frequencies: Counter = field(default_factory=Counter)
    embedding: Optional[Sequence[float]] = None

    @property
    def length(self) -> int:
        return len(self.tokens)


@dataclass
class ScoredChunk:
    """A retrieval hit, carrying why it was retrieved."""

    chunk: IndexedChunk
    score: float
    lexical_score: float = 0.0
    dense_score: float = 0.0
    # The query terms this passage actually contained. Shown to the caller so a
    # weak hit can be recognized as one — a result that matched on a single
    # common word is not the same as one that matched the clause identifier.
    matched_terms: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "chunk_id": self.chunk.chunk_id,
            "document_id": self.chunk.document_id,
            "title": self.chunk.title,
            "section": self.chunk.section,
            "content": self.chunk.content,
            "score": round(self.score, 5),
            "lexical_score": round(self.lexical_score, 5),
            "dense_score": round(self.dense_score, 5),
            "matched_terms": list(self.matched_terms),
        }


class EmbeddingProvider(ABC):
    """
    A source of dense vectors.

    Abstract because AI-ESO ships without one. A deployment that has an
    embedding service — a local model, a cloud endpoint — implements this and
    retrieval becomes hybrid; without one, retrieval stays lexical and nothing
    else changes.
    """

    @property
    @abstractmethod
    def model_name(self) -> str: ...

    @property
    @abstractmethod
    def dimensions(self) -> int: ...

    @abstractmethod
    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Vectors for each text, in the same order."""


def cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    """
    Cosine similarity, in pure Python.

    numpy is not a dependency here. These vectors are a few hundred dimensions
    and are compared against a candidate set already narrowed by the lexical
    pass, so the loop is short enough that the array library would buy nothing
    but an install.
    """
    if not left or not right or len(left) != len(right):
        return 0.0
    dot = 0.0
    left_norm = 0.0
    right_norm = 0.0
    for a, b in zip(left, right):
        dot += a * b
        left_norm += a * a
        right_norm += b * b
    if left_norm <= 0.0 or right_norm <= 0.0:
        return 0.0
    return dot / math.sqrt(left_norm * right_norm)


class LexicalIndex:
    """
    An in-memory BM25 index over one organization's corpus.

    In memory rather than in the database because scoring needs corpus-wide
    statistics — document frequency per term, average passage length — and
    computing those per query would mean a round trip per query term. A policy
    corpus is thousands of passages, which is single-digit megabytes here.

    That is the scaling limit and it is a real one: an organization with a
    corpus in the millions of passages needs a purpose-built index rather than
    this. `stats()` reports the size so the limit is visible before it is hit.

    Rebuilt wholesale on ingest rather than updated incrementally. Incremental
    updates to `document_frequency` are where stale-statistics bugs live, and
    ingestion is rare while queries are frequent.
    """

    def __init__(self) -> None:
        self._chunks: dict[str, IndexedChunk] = {}
        self._document_frequency: Counter = Counter()
        self._average_length: float = 0.0
        self._lock = threading.Lock()

    def build(self, chunks: Iterable[IndexedChunk]) -> None:
        materialized = list(chunks)
        for chunk in materialized:
            if not chunk.tokens:
                chunk.tokens = tokenize(chunk.content)
            if not chunk.term_frequencies:
                chunk.term_frequencies = Counter(chunk.tokens)

        document_frequency: Counter = Counter()
        for chunk in materialized:
            document_frequency.update(set(chunk.tokens))

        total_length = sum(chunk.length for chunk in materialized)

        with self._lock:
            self._chunks = {chunk.chunk_id: chunk for chunk in materialized}
            self._document_frequency = document_frequency
            self._average_length = (
                total_length / len(materialized) if materialized else 0.0
            )

        logger.info(
            "Lexical index built: %d passage(s), %d distinct term(s).",
            len(materialized),
            len(document_frequency),
        )

    def search(self, query: str, limit: int = 10) -> list[ScoredChunk]:
        query_terms = tokenize(query)
        if not query_terms:
            return []

        with self._lock:
            chunks = list(self._chunks.values())
            document_frequency = self._document_frequency
            average_length = self._average_length
            corpus_size = len(chunks)

        if corpus_size == 0:
            return []

        # Deduplicated but weighted: a term repeated in the query is a stronger
        # signal about what the asker wants.
        query_counts = Counter(query_terms)

        scored: list[ScoredChunk] = []
        for chunk in chunks:
            score = 0.0
            matched: list[str] = []
            for term, query_count in query_counts.items():
                frequency = chunk.term_frequencies.get(term, 0)
                if frequency == 0:
                    continue
                matched.append(term)

                # Robertson/Sparck-Jones IDF with the +0.5 smoothing. A term
                # present in more than half the corpus would otherwise score
                # negative and actively penalize documents containing it.
                appearances = document_frequency.get(term, 0)
                idf = math.log(
                    1.0
                    + (corpus_size - appearances + 0.5) / (appearances + 0.5)
                )

                normalization = BM25_K1 * (
                    1 - BM25_B + BM25_B * (chunk.length / average_length)
                    if average_length > 0
                    else 1
                )
                score += (
                    idf
                    * (frequency * (BM25_K1 + 1))
                    / (frequency + normalization)
                    * query_count
                )

            if score > 0:
                scored.append(
                    ScoredChunk(
                        chunk=chunk,
                        score=score,
                        lexical_score=score,
                        matched_terms=tuple(sorted(matched)),
                    )
                )

        scored.sort(key=lambda hit: hit.score, reverse=True)
        return scored[:limit]

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._chunks)

    def stats(self) -> dict[str, object]:
        with self._lock:
            return {
                "passages": len(self._chunks),
                "distinct_terms": len(self._document_frequency),
                "average_passage_tokens": round(self._average_length, 1),
                # Surfaced because the in-memory design has a real ceiling and
                # an operator should see it approaching rather than discover it.
                "approaching_scale_limit": len(self._chunks) > 50_000,
            }

    def clear(self) -> None:
        with self._lock:
            self._chunks.clear()
            self._document_frequency.clear()
            self._average_length = 0.0


def reciprocal_rank_fusion(
    rankings: Sequence[Sequence[ScoredChunk]],
    k: int = 60,
    limit: int = 10,
) -> list[ScoredChunk]:
    """
    Merge several rankings by position rather than by score.

    BM25 scores and cosine similarities are on incomparable scales — one is
    unbounded and corpus-dependent, the other is bounded to [-1, 1] — so
    combining them numerically means whichever happens to produce larger
    numbers dominates, regardless of which is more relevant.

    Reciprocal rank fusion uses only each result's *position* in its own
    ranking, which sidesteps the scale problem entirely. The constant k damps
    the influence of top positions so one ranking being confidently wrong does
    not override agreement further down; 60 is the value from the original
    paper and behaves well without tuning.
    """
    fused: dict[str, ScoredChunk] = {}
    totals: dict[str, float] = {}

    for ranking in rankings:
        for position, hit in enumerate(ranking, start=1):
            chunk_id = hit.chunk.chunk_id
            totals[chunk_id] = totals.get(chunk_id, 0.0) + 1.0 / (k + position)

            existing = fused.get(chunk_id)
            if existing is None:
                fused[chunk_id] = ScoredChunk(
                    chunk=hit.chunk,
                    score=0.0,
                    lexical_score=hit.lexical_score,
                    dense_score=hit.dense_score,
                    matched_terms=hit.matched_terms,
                )
            else:
                # Keep each ranking's contribution visible so a caller can see
                # whether a hit came from term overlap, semantic similarity, or
                # both agreeing.
                existing.lexical_score = max(existing.lexical_score, hit.lexical_score)
                existing.dense_score = max(existing.dense_score, hit.dense_score)
                if hit.matched_terms and not existing.matched_terms:
                    existing.matched_terms = hit.matched_terms

    for chunk_id, total in totals.items():
        fused[chunk_id].score = total

    ordered = sorted(fused.values(), key=lambda hit: hit.score, reverse=True)
    return ordered[:limit]
