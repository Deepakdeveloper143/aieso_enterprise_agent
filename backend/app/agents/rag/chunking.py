from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Iterator, Optional

from app.cost.pricing import estimate_tokens

logger = logging.getLogger(__name__)

# Chunk sizing. Large enough that a passage carries its own context — a
# retrieved fragment that needs the paragraph before it to make sense is worse
# than useless in a prompt — and small enough that several fit alongside the
# security data in a single request.
DEFAULT_CHUNK_TOKENS = 320
DEFAULT_OVERLAP_TOKENS = 48
MIN_CHUNK_TOKENS = 24

# Markdown ATX headings and common numbered-clause forms. Policy documents are
# overwhelmingly one of these two shapes.
_HEADING = re.compile(
    r"^\s{0,3}(?:(#{1,6})\s+(?P<atx>.+?)\s*#*|"
    r"(?P<numbered>\d+(?:\.\d+)*\.?\s+[A-Z][^\n]{2,120}))\s*$"
)
_PARAGRAPH_BREAK = re.compile(r"\n\s*\n")
# Sentence boundary that does not fire on "e.g.", "No.", or "1." — splitting
# there would cut a clause in half and produce a citation that quotes a
# fragment.
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z(\[])")


@dataclass(frozen=True)
class Chunk:
    """One retrievable passage, with the heading path it sits under."""

    ordinal: int
    content: str
    section: Optional[str]
    token_estimate: int

    def to_dict(self) -> dict[str, object]:
        return {
            "ordinal": self.ordinal,
            "content": self.content,
            "section": self.section,
            "token_estimate": self.token_estimate,
        }


def _heading_of(line: str) -> Optional[tuple[int, str]]:
    """Return (depth, title) when a line is a heading."""
    match = _HEADING.match(line)
    if not match:
        return None
    if match.group("atx"):
        return len(match.group(1)), match.group("atx").strip()
    numbered = match.group("numbered").strip()
    # "3.2.1 Access Control" is depth 3; the numbering carries the level.
    prefix = numbered.split()[0].rstrip(".")
    return prefix.count(".") + 1, numbered


def _section_path(stack: list[tuple[int, str]]) -> Optional[str]:
    return " > ".join(title for _, title in stack) if stack else None


def _split_oversized(text: str, limit: int) -> Iterator[str]:
    """
    Break a passage that exceeds the limit on its own.

    Sentence boundaries first, because a chunk cut mid-sentence produces a
    citation that quotes a fragment — which an analyst cannot check against the
    source. Only a single sentence longer than the whole budget falls back to a
    hard character split, and that is rare enough to accept.
    """
    sentences = _SENTENCE.split(text)
    current: list[str] = []
    current_tokens = 0

    for sentence in sentences:
        tokens = estimate_tokens(sentence)
        if tokens > limit:
            if current:
                yield " ".join(current)
                current, current_tokens = [], 0
            # Roughly four characters per token, matching the estimator.
            span = limit * 4
            for start in range(0, len(sentence), span):
                yield sentence[start : start + span]
            continue

        if current_tokens + tokens > limit and current:
            yield " ".join(current)
            current, current_tokens = [], 0

        current.append(sentence)
        current_tokens += tokens

    if current:
        yield " ".join(current)


def chunk_document(
    content: str,
    chunk_tokens: int = DEFAULT_CHUNK_TOKENS,
    overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
) -> list[Chunk]:
    """
    Split a document into overlapping, heading-aware passages.

    Structure-aware rather than a fixed-width window. A policy is organized
    into clauses, and a chunk that spans the end of one clause and the start of
    an unrelated one retrieves for both and answers neither. Splitting on
    headings and paragraphs keeps a passage about one thing.

    Consecutive chunks overlap so a statement spanning a paragraph boundary is
    fully present in at least one of them — otherwise the sentence that
    actually answers the question can end up split across two chunks and
    retrieved by neither.
    """
    text = (content or "").replace("\r\n", "\n").strip()
    if not text:
        return []
    if chunk_tokens < MIN_CHUNK_TOKENS:
        raise ValueError(f"chunk_tokens must be at least {MIN_CHUNK_TOKENS}.")
    if overlap_tokens >= chunk_tokens:
        raise ValueError("overlap_tokens must be smaller than chunk_tokens.")

    chunks: list[Chunk] = []
    heading_stack: list[tuple[int, str]] = []
    buffer: list[str] = []
    buffer_tokens = 0
    buffer_section = None

    def flush() -> None:
        nonlocal buffer, buffer_tokens, buffer_section
        if not buffer:
            return
        body = "\n\n".join(buffer).strip()
        if body:
            for piece in _split_oversized(body, chunk_tokens):
                piece = piece.strip()
                if not piece:
                    continue
                chunks.append(
                    Chunk(
                        ordinal=len(chunks),
                        content=piece,
                        section=buffer_section,
                        token_estimate=estimate_tokens(piece),
                    )
                )
        buffer, buffer_tokens = [], 0

    for block in _PARAGRAPH_BREAK.split(text):
        block = block.strip()
        if not block:
            continue

        heading = _heading_of(block.split("\n", 1)[0]) if block else None
        if heading is not None and len(block.split("\n")) <= 2:
            # A heading starts a new passage: the text under it is about
            # something else than the text above it.
            flush()
            depth, title = heading
            while heading_stack and heading_stack[-1][0] >= depth:
                heading_stack.pop()
            heading_stack.append((depth, title))
            buffer_section = _section_path(heading_stack)
            continue

        if buffer_section is None:
            buffer_section = _section_path(heading_stack)

        block_tokens = estimate_tokens(block)
        if buffer and buffer_tokens + block_tokens > chunk_tokens:
            flush()
            buffer_section = _section_path(heading_stack)

        buffer.append(block)
        buffer_tokens += block_tokens

    flush()

    return _apply_overlap(chunks, overlap_tokens) if overlap_tokens > 0 else chunks


def _apply_overlap(chunks: list[Chunk], overlap_tokens: int) -> list[Chunk]:
    """
    Prefix each chunk with the tail of the one before it.

    Only within the same section: carrying the end of one clause into the start
    of an unrelated one is exactly the cross-topic contamination that chunking
    on headings exists to avoid.
    """
    if len(chunks) < 2:
        return chunks

    overlapped: list[Chunk] = [chunks[0]]
    for previous, current in zip(chunks, chunks[1:]):
        if previous.section != current.section:
            overlapped.append(current)
            continue

        tail_chars = overlap_tokens * 4
        tail = previous.content[-tail_chars:].lstrip()
        # Start the carried text at a sentence boundary where one is available,
        # so the prefix reads as prose rather than beginning mid-word.
        boundary = _SENTENCE.search(tail)
        if boundary:
            tail = tail[boundary.end() :]

        merged = f"{tail}\n\n{current.content}" if tail else current.content
        overlapped.append(
            Chunk(
                ordinal=current.ordinal,
                content=merged,
                section=current.section,
                token_estimate=estimate_tokens(merged),
            )
        )
    return overlapped
