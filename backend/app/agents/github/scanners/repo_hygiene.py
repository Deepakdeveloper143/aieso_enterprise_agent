from __future__ import annotations

import logging
import os
import subprocess
from typing import Any, AsyncIterator

from app.agents.github.scanners.base import (
    BaseScanner,
    ScannerContext,
    resolve_repo_paths,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Files that must never be tracked. Each either holds credentials directly or
# is a key.
_MUST_NEVER_BE_TRACKED: tuple[tuple[str, str], ...] = (
    (".env", "environment files routinely hold database URLs, API keys, and signing secrets"),
    (".env.local", "a local environment override, which holds real credentials by convention"),
    (".env.production", "production environment configuration"),
    ("id_rsa", "an SSH private key"),
    ("id_ed25519", "an SSH private key"),
    (".npmrc", "npm configuration, which often embeds a publish token"),
    (".pypirc", "PyPI configuration, which embeds an upload token"),
    ("credentials", "a cloud credentials file"),
    ("service-account.json", "a Google service account key"),
)

_SECRET_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".pfx", ".p12", ".keystore", ".jks"})

# Patterns a .gitignore should carry so these files cannot be committed by
# accident in the first place.
_EXPECTED_IGNORE_PATTERNS: tuple[tuple[str, str], ...] = (
    (".env", "environment files"),
    ("*.pem", "certificate and key files"),
    ("*.key", "private key files"),
)

_GIT_TIMEOUT_SECONDS = 30


class RepoHygieneScanner(BaseScanner):
    """
    Checks repository-level controls: whether credential-bearing files are
    tracked, and whether .gitignore would prevent them being added.

    Tracked-file checks use git itself rather than the filesystem, because
    what matters is what is committed and distributed to every clone — not
    what happens to exist in the working directory.
    """

    name = "repo_hygiene"
    description = "Repository hygiene and tracked-secret analysis"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for root in resolve_repo_paths(ctx):
            for finding in await self.run_blocking(self._scan_repo, root):
                yield finding

    def _scan_repo(self, root: str) -> list[AgentFinding]:
        if not os.path.isdir(os.path.join(root, ".git")):
            logger.debug("Not a git repository, skipping hygiene checks: %s", root)
            return []

        tracked = self._tracked_files(root)
        if tracked is None:
            return []

        findings: list[AgentFinding] = []
        findings.extend(self._check_tracked_secrets(root, tracked))
        findings.extend(self._check_gitignore(root))
        return findings

    @staticmethod
    def _tracked_files(root: str) -> list[str] | None:
        """List files git actually tracks. Returns None when git is unusable."""
        try:
            result = subprocess.run(
                ["git", "-C", root, "ls-files"],
                capture_output=True,
                text=True,
                timeout=_GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("Could not enumerate tracked files in %s: %s", root, exc)
            return None

        if result.returncode != 0:
            logger.warning("git ls-files failed in %s: %s", root, result.stderr[:200])
            return None
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    def _check_tracked_secrets(self, root: str, tracked: list[str]) -> list[AgentFinding]:
        offenders: list[dict[str, str]] = []

        for path in tracked:
            name = os.path.basename(path).lower()
            extension = os.path.splitext(path)[1].lower()

            for candidate, why in _MUST_NEVER_BE_TRACKED:
                # Exact filename, or a .env variant, but not .env.example.
                if name == candidate or (candidate == ".env" and name.startswith(".env.")):
                    if name.endswith((".example", ".sample", ".template", ".dist")):
                        continue
                    offenders.append({"path": path, "reason": why})
                    break
            else:
                if extension in _SECRET_EXTENSIONS:
                    offenders.append({"path": path, "reason": f"a {extension} key or certificate file"})

        if not offenders:
            return []

        listed = "\n".join(f"  • {o['path']} — {o['reason']}" for o in offenders[:15])
        return [
            AgentFinding(
                finding_type="exposed_secret",
                severity="critical",
                title=f"{len(offenders)} credential-bearing file(s) are tracked by git",
                description=(
                    f"The following files are committed to the repository:\n\n{listed}"
                    + (f"\n  … and {len(offenders) - 15} more" if len(offenders) > 15 else "")
                    + "\n\nEach of these holds credentials or key material by convention. "
                    "Anything committed is present in every clone and in the repository's "
                    "history, so removing the file in a later commit does not undo the "
                    "exposure.\n\nTreat the contained credentials as compromised and rotate "
                    "them. Then remove the files from tracking, add them to .gitignore, and "
                    "purge them from history if the repository is or ever was shared."
                ),
                raw_data={"tracked_files": offenders[:30], "count": len(offenders)},
                mitre_tactic="Credential Access",
                mitre_technique="T1552.001",
                asset_path=offenders[0]["path"],
                confidence_score=0.95,
                tags=["secret", "git", "devsecops", "supply_chain"],
            )
        ]

    def _check_gitignore(self, root: str) -> list[AgentFinding]:
        gitignore = os.path.join(root, ".gitignore")

        if not os.path.isfile(gitignore):
            return [
                AgentFinding(
                    finding_type="misconfiguration",
                    severity="medium",
                    title="Repository has no .gitignore",
                    description=(
                        "No .gitignore file is present, so nothing prevents environment "
                        "files, private keys, or local configuration from being committed "
                        "by accident. Because a committed secret persists in history and "
                        "in every clone, prevention is materially cheaper than remediation."
                    ),
                    raw_data={"repository": root},
                    asset_path=".gitignore",
                    confidence_score=1.0,
                    tags=["git", "hygiene", "devsecops"],
                )
            ]

        try:
            with open(gitignore, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except OSError:
            return []

        entries = {
            line.strip().lstrip("/")
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

        missing = [
            (pattern, label)
            for pattern, label in _EXPECTED_IGNORE_PATTERNS
            if not any(pattern in entry for entry in entries)
        ]
        if not missing:
            return []

        listed = "\n".join(f"  • {pattern} — {label}" for pattern, label in missing)
        return [
            AgentFinding(
                finding_type="misconfiguration",
                severity="low",
                title=f".gitignore does not cover {len(missing)} credential file pattern(s)",
                description=(
                    f"The repository's .gitignore does not exclude:\n\n{listed}\n\n"
                    f"Nothing is currently committed under these patterns, so this is "
                    f"preventative rather than an active exposure — but a committed secret "
                    f"cannot be fully retracted, which makes the guard worth having before "
                    f"it is needed."
                ),
                raw_data={"missing_patterns": [p for p, _ in missing]},
                asset_path=".gitignore",
                confidence_score=1.0,
                tags=["git", "hygiene", "preventative", "devsecops"],
            )
        ]
