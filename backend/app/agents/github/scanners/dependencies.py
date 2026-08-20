from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, AsyncIterator, Optional

from app.agents.github.scanners.base import (
    BaseScanner,
    ScannerContext,
    resolve_repo_paths,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Manifests this scanner understands. Lock files are read separately because
# a resolved lock is what actually determines the installed tree.
_PYTHON_MANIFESTS = ("requirements.txt", "requirements-dev.txt", "constraints.txt")
_NODE_MANIFEST = "package.json"

# A requirement pinned with == is reproducible. Anything else resolves at
# install time, so the build is not the same twice and a compromised release
# is picked up automatically.
_PINNED_PYTHON = re.compile(r"^[A-Za-z0-9._\-\[\]]+\s*==\s*[^\s;]+")
_PYTHON_NAME = re.compile(r"^([A-Za-z0-9._\-]+)")

# Installing straight from a URL or VCS reference bypasses the index entirely,
# along with whatever signing and scanning it provides.
_DIRECT_REFERENCE = re.compile(r"(?:^|\s)(?:https?://|git\+|hg\+|svn\+|bzr\+|file://)", re.IGNORECASE)

# npm range operators. "^1.2.3" accepts any 1.x, so a compromised minor
# release is installed without any change to the repository.
_NPM_FLOATING = re.compile(r"^[\^~]|^\*$|^latest$|^>|^<|\|\||\s-\s| x$|\.x")


class DependencyScanner(BaseScanner):
    """
    Analyzes dependency manifests for supply-chain exposure.

    Focuses on what is determinable from the repository alone: whether builds
    are reproducible, whether packages come from the index or from arbitrary
    URLs, and whether any declared package matches a supplied advisory set.

    Vulnerability matching requires a current advisory feed, which belongs to
    the Threat Intelligence agent. Rather than embedding a CVE list that is
    stale the day it ships, advisories arrive per scan through task options.
    """

    name = "dependencies"
    description = "Dependency manifest and supply-chain analysis"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        advisories = self._normalize_advisories(ctx.options.get("advisories"))
        for root in resolve_repo_paths(ctx):
            for finding in await self.run_blocking(self._scan_repo, root, advisories):
                yield finding

    @staticmethod
    def _normalize_advisories(raw: Any) -> dict[str, str]:
        """Accept {"package": "reason"} or a plain list of package names."""
        if not raw:
            return {}
        if isinstance(raw, dict):
            return {str(k).lower().strip(): str(v) for k, v in raw.items()}
        if isinstance(raw, (list, tuple, set)):
            return {str(item).lower().strip(): "listed in supplied advisories" for item in raw}
        return {}

    def _scan_repo(self, root: str, advisories: dict[str, str]) -> list[AgentFinding]:
        findings: list[AgentFinding] = []

        for dirpath, dirnames, filenames in os.walk(root, topdown=True, onerror=None):
            from app.agents.github.scanners.base import EXCLUDED_DIRECTORIES

            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRECTORIES]

            for filename in filenames:
                path = os.path.join(dirpath, filename)
                relative = os.path.relpath(path, root).replace("\\", "/")

                if filename in _PYTHON_MANIFESTS:
                    findings.extend(self._scan_python(path, relative, advisories))
                elif filename == _NODE_MANIFEST:
                    findings.extend(self._scan_node(path, relative, advisories))

        return findings

    # ------------------------------------------------------------------

    def _scan_python(
        self, path: str, relative: str, advisories: dict[str, str]
    ) -> list[AgentFinding]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError:
            return []

        unpinned: list[str] = []
        direct: list[str] = []
        flagged: list[dict[str, str]] = []
        total = 0

        for raw_line in lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                # Skip pip flags and -r includes; they are not requirements.
                continue
            total += 1

            if _DIRECT_REFERENCE.search(line):
                direct.append(line[:200])
                continue

            if not _PINNED_PYTHON.match(line):
                unpinned.append(line[:200])

            name_match = _PYTHON_NAME.match(line)
            if name_match:
                name = name_match.group(1).lower()
                if name in advisories:
                    flagged.append({"package": name, "reason": advisories[name], "line": line[:200]})

        findings: list[AgentFinding] = []
        if unpinned:
            findings.append(self._unpinned_finding(relative, unpinned, total, "Python"))
        if direct:
            findings.append(self._direct_reference_finding(relative, direct))
        if flagged:
            findings.append(self._advisory_finding(relative, flagged))
        return findings

    def _scan_node(
        self, path: str, relative: str, advisories: dict[str, str]
    ) -> list[AgentFinding]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                manifest = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return []
        if not isinstance(manifest, dict):
            return []

        floating: list[str] = []
        direct: list[str] = []
        flagged: list[dict[str, str]] = []
        total = 0

        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            block = manifest.get(section)
            if not isinstance(block, dict):
                continue
            for name, spec in block.items():
                total += 1
                spec_text = str(spec)

                if _DIRECT_REFERENCE.search(spec_text) or spec_text.startswith("github:"):
                    direct.append(f"{name}: {spec_text[:120]}")
                    continue
                if _NPM_FLOATING.search(spec_text):
                    floating.append(f"{name}: {spec_text[:120]}")
                if str(name).lower() in advisories:
                    flagged.append(
                        {
                            "package": str(name),
                            "reason": advisories[str(name).lower()],
                            "line": f"{name}: {spec_text[:120]}",
                        }
                    )

        findings: list[AgentFinding] = []
        if floating:
            findings.append(self._unpinned_finding(relative, floating, total, "npm"))
        if direct:
            findings.append(self._direct_reference_finding(relative, direct))
        if flagged:
            findings.append(self._advisory_finding(relative, flagged))

        lockfile = os.path.join(os.path.dirname(path), "package-lock.json")
        if floating and not os.path.isfile(lockfile):
            findings.append(
                AgentFinding(
                    finding_type="supply_chain",
                    severity="medium",
                    title=f"Floating npm ranges with no lock file: {relative}",
                    description=(
                        f"'{relative}' declares version ranges but no package-lock.json is "
                        f"committed alongside it.\n\nWithout a lock file nothing records "
                        f"which versions were actually installed, so two builds from the "
                        f"same commit can differ, and a compromised release inside an "
                        f"accepted range is picked up silently. Commit the lock file."
                    ),
                    raw_data={"manifest": relative, "floating_count": len(floating)},
                    mitre_tactic="Initial Access",
                    mitre_technique="T1195.001",
                    asset_path=relative,
                    confidence_score=1.0,
                    tags=["dependencies", "reproducibility", "devsecops"],
                )
            )

        return findings

    # ------------------------------------------------------------------

    @staticmethod
    def _unpinned_finding(
        relative: str, entries: list[str], total: int, ecosystem: str
    ) -> AgentFinding:
        listed = "\n".join(f"  • {e}" for e in entries[:15])
        return AgentFinding(
            finding_type="supply_chain",
            severity="medium",
            title=f"{len(entries)} unpinned {ecosystem} dependencies in {relative}",
            description=(
                f"{len(entries)} of {total} declared dependencies in '{relative}' are not "
                f"pinned to an exact version:\n\n{listed}"
                + (f"\n  … and {len(entries) - 15} more" if len(entries) > 15 else "")
                + "\n\nAn unpinned dependency resolves at install time, so the build is not "
                "reproducible and a newly published — or newly compromised — release is "
                "adopted without any change to this repository. Pin exact versions and "
                "update them deliberately."
            ),
            raw_data={
                "manifest": relative,
                "ecosystem": ecosystem,
                "unpinned_count": len(entries),
                "total_dependencies": total,
                "entries": entries[:40],
            },
            mitre_tactic="Initial Access",
            mitre_technique="T1195.001",
            asset_path=relative,
            confidence_score=1.0,
            tags=["dependencies", "unpinned", "supply_chain", "devsecops"],
        )

    @staticmethod
    def _direct_reference_finding(relative: str, entries: list[str]) -> AgentFinding:
        listed = "\n".join(f"  • {e}" for e in entries[:15])
        return AgentFinding(
            finding_type="supply_chain",
            severity="high",
            title=f"Dependencies installed from direct URLs in {relative}",
            description=(
                f"'{relative}' installs {len(entries)} dependency/dependencies directly "
                f"from a URL or version control reference:\n\n{listed}\n\n"
                f"These bypass the package index and whatever verification it provides. "
                f"A branch reference is mutable, so the installed code can change without "
                f"any change here; and the host serving it becomes a dependency of your "
                f"build. Prefer published, pinned releases, or vendor the code explicitly "
                f"so it is reviewable."
            ),
            raw_data={"manifest": relative, "entries": entries[:30]},
            mitre_tactic="Initial Access",
            mitre_technique="T1195.001",
            asset_path=relative,
            confidence_score=1.0,
            tags=["dependencies", "direct_reference", "supply_chain", "devsecops"],
        )

    @staticmethod
    def _advisory_finding(relative: str, flagged: list[dict[str, str]]) -> AgentFinding:
        listed = "\n".join(f"  • {f['package']} — {f['reason']}" for f in flagged[:15])
        return AgentFinding(
            finding_type="vulnerable_dependency",
            severity="critical",
            title=f"{len(flagged)} dependencies match supplied advisories in {relative}",
            description=(
                f"The following declared dependencies match the advisory set supplied for "
                f"this scan:\n\n{listed}\n\n"
                f"This is a name match against provided intelligence rather than a version "
                f"range comparison, so confirm the installed version is actually affected "
                f"before treating it as exploitable."
            ),
            raw_data={"manifest": relative, "packages": flagged[:30]},
            mitre_tactic="Initial Access",
            mitre_technique="T1195.001",
            asset_path=relative,
            confidence_score=0.85,
            tags=["dependencies", "advisory", "supply_chain", "devsecops"],
        )
