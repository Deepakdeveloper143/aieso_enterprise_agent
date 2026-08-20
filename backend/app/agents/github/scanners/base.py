from __future__ import annotations

import logging
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterator, Optional

from app.agents.scanner_base import BaseScanner, ScannerContext

logger = logging.getLogger(__name__)

__all__ = [
    "BaseScanner",
    "ScannerContext",
    "RepoFile",
    "redact",
    "shannon_entropy",
    "iter_repo_files",
    "resolve_repo_paths",
    "tracked_files",
    "is_probably_test_or_example",
    "EXCLUDED_DIRECTORIES",
]

# Directories that are never source: dependency trees, build output, virtual
# environments, and version control internals. Scanning them produces enormous
# volumes of findings about code the team does not own.
EXCLUDED_DIRECTORIES: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "env", ".env.d", "dist", "build", "target", "out", ".next", ".nuxt",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "htmlcov",
    "site-packages", "vendor", "bower_components", ".gradle", ".idea",
    ".vscode", "coverage", ".terraform", "bin", "obj",
})

# Lock files record resolved dependency trees. They contain long hashes that
# look like secrets to an entropy check but never are.
_LOCK_FILES: frozenset[str] = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "Cargo.lock", "composer.lock", "go.sum", "uv.lock",
    "gemfile.lock", "packages.lock.json",
})

# Binary and media extensions — nothing text-based to scan.
_BINARY_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe", ".dll", ".so",
    ".dylib", ".pyc", ".pyo", ".class", ".jar", ".war", ".woff", ".woff2",
    ".ttf", ".eot", ".mp4", ".mp3", ".wav", ".avi", ".mov", ".db", ".sqlite",
})

_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_FILES = 20_000

# Paths whose contents are examples or fixtures by convention. A credential
# here is far more likely to be a placeholder than a live key.
_TEST_PATH_MARKERS: tuple[str, ...] = (
    "/test/", "/tests/", "\\test\\", "\\tests\\",
    "/spec/", "\\spec\\", "/fixtures/", "\\fixtures\\",
    "/examples/", "\\examples\\", "/sample/", "\\sample\\",
    "/mock", "\\mock", "/__tests__/", "\\__tests__\\",
)

_EXAMPLE_FILE_MARKERS: tuple[str, ...] = (
    ".example", ".sample", ".template", ".dist", "-example", "-sample",
)


@dataclass
class RepoFile:
    path: str
    relative_path: str
    size_bytes: int

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    @property
    def extension(self) -> str:
        return os.path.splitext(self.path)[1].lower()

    def read_text(self) -> Optional[str]:
        try:
            with open(self.path, "r", encoding="utf-8", errors="strict") as handle:
                return handle.read()
        except (UnicodeDecodeError, ValueError):
            # Not text; nothing a source scanner can meaningfully inspect.
            return None
        except (OSError, PermissionError) as exc:
            logger.debug("Cannot read %s: %s", self.path, exc)
            return None


def resolve_repo_paths(ctx: ScannerContext) -> list[str]:
    """
    Determine which repositories to scan.

    Explicit paths win. Otherwise the scan targets the current working
    directory, which is what a developer-machine or CI invocation means.
    """
    options = ctx.options or {}
    candidates = options.get("repo_paths") or options.get("repo_path")
    if isinstance(candidates, str):
        candidates = [candidates]
    if not candidates:
        candidates = [os.getcwd()]

    resolved: list[str] = []
    for candidate in candidates:
        path = os.path.abspath(os.path.expandvars(str(candidate)))
        if os.path.isdir(path):
            resolved.append(path)
        else:
            logger.warning("Repository path does not exist or is not a directory: %s", path)
    return resolved


def iter_repo_files(root: str, include_lock_files: bool = False) -> Iterator[RepoFile]:
    """Walk a repository, skipping dependency trees, build output, and binaries."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, onerror=None):
        # Pruning in place stops os.walk from descending, which is what keeps
        # node_modules from dominating the scan.
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRECTORIES]

        for filename in filenames:
            if not include_lock_files and filename.lower() in _LOCK_FILES:
                continue
            if os.path.splitext(filename)[1].lower() in _BINARY_EXTENSIONS:
                continue

            full_path = os.path.join(dirpath, filename)
            try:
                size = os.path.getsize(full_path)
            except OSError:
                continue
            if size == 0 or size > _MAX_FILE_BYTES:
                continue

            count += 1
            if count > _MAX_FILES:
                logger.warning("File cap of %d reached while scanning %s", _MAX_FILES, root)
                return

            yield RepoFile(
                path=full_path,
                relative_path=os.path.relpath(full_path, root).replace("\\", "/"),
                size_bytes=size,
            )


_GIT_TIMEOUT_SECONDS = 30


def tracked_files(root: str) -> Optional[set[str]]:
    """
    The set of repository-relative paths git tracks.

    Returns None when the directory is not a git repository or git is
    unavailable, which callers must treat as "unknown" rather than "nothing is
    tracked" — assuming the latter would silently downgrade every finding.
    """
    import subprocess

    if not os.path.isdir(os.path.join(root, ".git")):
        return None

    try:
        result = subprocess.run(
            ["git", "-C", root, "ls-files"],
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("Could not list tracked files in %s: %s", root, exc)
        return None

    if result.returncode != 0:
        return None
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def is_probably_test_or_example(path: str) -> bool:
    """
    Whether a path is conventionally a fixture, example, or template.

    Used to lower confidence rather than to suppress: a real credential does
    sometimes end up in a test file, so this changes the severity rather than
    hiding the finding.
    """
    normalized = "/" + path.replace("\\", "/").strip("/") + "/"
    lowered = normalized.lower()
    if any(marker in lowered for marker in _TEST_PATH_MARKERS):
        return True
    name = os.path.basename(path).lower()
    return any(marker in name for marker in _EXAMPLE_FILE_MARKERS)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


_REDACT_KEEP = 4


def redact(secret: str) -> str:
    """
    Mask a discovered credential, keeping only enough to identify it.

    A security tool that copies live secrets into its findings database, audit
    log, and LLM prompts has widened the exposure it was meant to report. Only
    a prefix and a length are retained, which is enough for an engineer to
    locate the value without the record itself becoming a disclosure.
    """
    if not secret:
        return ""
    cleaned = secret.strip()
    if len(cleaned) <= _REDACT_KEEP * 2:
        return "*" * len(cleaned)
    return f"{cleaned[:_REDACT_KEEP]}{'*' * 8}[redacted, {len(cleaned)} chars]"
