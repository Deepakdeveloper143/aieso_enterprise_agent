from __future__ import annotations

import logging
import os
import re
from typing import Any, AsyncIterator

from app.agents.github.scanners.base import (
    BaseScanner,
    ScannerContext,
    resolve_repo_paths,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

_DOCKERFILE_NAMES = ("dockerfile",)

# A floating base image tag means the image rebuilt tomorrow is not the image
# built today, and a compromised upstream push is adopted automatically.
_FLOATING_TAG = re.compile(r"^(?P<image>[^\s:@]+)(?::(?P<tag>[^\s@]+))?$")
_MUTABLE_TAGS: frozenset[str] = frozenset({"latest", "main", "master", "stable", "edge", ""})

# Piping a downloaded script straight into a shell executes whatever the host
# serves at build time, with no verification and no record of what ran.
_CURL_PIPE_SHELL = re.compile(
    r"(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b", re.IGNORECASE
)

# Build arguments and environment variables are baked into image layers and
# are readable by anyone who can pull the image.
_SECRET_ENV_NAME = re.compile(
    r"\b([A-Za-z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY|"
    r"ACCESS_?KEY|CREDENTIAL)[A-Za-z0-9_]*)\s*=\s*(\S+)",
    re.IGNORECASE,
)

_PLACEHOLDER_MARKERS = ("changeme", "example", "placeholder", "your-", "your_", "${", "<", "xxx")


class ContainerScanner(BaseScanner):
    """
    Analyzes Dockerfiles for hardening and supply-chain issues.

    A container image is a distribution artifact: whatever ends up in a layer
    travels with it, including credentials that were only meant to exist at
    build time.
    """

    name = "containers"
    description = "Dockerfile hardening and supply-chain analysis"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for root in resolve_repo_paths(ctx):
            for finding in await self.run_blocking(self._scan_repo, root):
                yield finding

    def _scan_repo(self, root: str) -> list[AgentFinding]:
        from app.agents.github.scanners.base import EXCLUDED_DIRECTORIES

        findings: list[AgentFinding] = []
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, onerror=None):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRECTORIES]
            for filename in filenames:
                if not filename.lower().startswith(_DOCKERFILE_NAMES):
                    continue
                path = os.path.join(dirpath, filename)
                relative = os.path.relpath(path, root).replace("\\", "/")
                findings.extend(self._analyze(path, relative))
        return findings

    def _analyze(self, path: str, relative: str) -> list[AgentFinding]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError:
            return []

        findings: list[AgentFinding] = []
        floating_images: list[dict[str, Any]] = []
        curl_pipes: list[dict[str, Any]] = []
        baked_secrets: list[dict[str, Any]] = []
        has_user_directive = False
        instructions = 0

        for number, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            instructions += 1
            upper = line.upper()

            if upper.startswith("FROM "):
                detail = self._check_base_image(line)
                if detail:
                    floating_images.append({**detail, "line": number})

            elif upper.startswith("USER "):
                # A USER directive that switches away from root is what matters.
                target = line.split(None, 1)[1].strip().lower() if len(line.split()) > 1 else ""
                if target and not target.startswith("root") and target != "0":
                    has_user_directive = True

            if _CURL_PIPE_SHELL.search(line):
                curl_pipes.append({"line": number, "content": line[:200]})

            if upper.startswith(("ENV ", "ARG ")):
                for match in _SECRET_ENV_NAME.finditer(line):
                    value = match.group(2)
                    if self._looks_like_placeholder(value):
                        continue
                    baked_secrets.append(
                        {"line": number, "variable": match.group(1), "length": len(value)}
                    )

        if floating_images:
            findings.append(self._floating_image_finding(relative, floating_images))
        if curl_pipes:
            findings.append(self._curl_pipe_finding(relative, curl_pipes))
        if baked_secrets:
            findings.append(self._baked_secret_finding(relative, baked_secrets))
        if instructions and not has_user_directive:
            findings.append(self._root_user_finding(relative))

        return findings

    @staticmethod
    def _looks_like_placeholder(value: str) -> bool:
        lowered = value.strip().strip("\"'").lower()
        if not lowered or len(set(lowered)) < 5:
            return True
        return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)

    @staticmethod
    def _check_base_image(line: str) -> dict[str, Any] | None:
        parts = line.split()
        if len(parts) < 2:
            return None
        reference = parts[1]

        # A digest pin is immutable and is exactly what we want to see.
        if "@sha256:" in reference:
            return None
        # Multi-stage builds reference earlier stages by name, not a registry.
        if len(parts) >= 4 and parts[2].upper() == "AS":
            pass
        if reference.lower() in ("scratch",):
            return None

        match = _FLOATING_TAG.match(reference)
        if not match:
            return None
        tag = (match.group("tag") or "").lower()
        if tag in _MUTABLE_TAGS:
            return {"image": reference, "tag": tag or "latest (implicit)"}
        return None

    # ------------------------------------------------------------------

    @staticmethod
    def _floating_image_finding(relative: str, images: list[dict]) -> AgentFinding:
        listed = "\n".join(f"  • line {i['line']}: {i['image']} (tag: {i['tag']})" for i in images[:10])
        return AgentFinding(
            finding_type="supply_chain",
            severity="medium",
            title=f"Base image is not pinned to a digest: {relative}",
            description=(
                f"'{relative}' references base images by a mutable tag:\n\n{listed}\n\n"
                f"A tag can be repointed at different content by whoever publishes the "
                f"image, so the same Dockerfile produces different images over time and a "
                f"compromised upstream push is adopted on the next build. Pin to a digest "
                f"(image@sha256:...) and update it deliberately."
            ),
            raw_data={"dockerfile": relative, "images": images[:20]},
            mitre_tactic="Initial Access",
            mitre_technique="T1195.002",
            asset_path=relative,
            confidence_score=1.0,
            tags=["container", "unpinned_image", "supply_chain", "devsecops"],
        )

    @staticmethod
    def _curl_pipe_finding(relative: str, entries: list[dict]) -> AgentFinding:
        listed = "\n".join(f"  • line {e['line']}: {e['content']}" for e in entries[:8])
        return AgentFinding(
            finding_type="supply_chain",
            severity="high",
            title=f"Remote script piped directly to a shell: {relative}",
            description=(
                f"'{relative}' downloads and executes a script in one step:\n\n{listed}\n\n"
                f"Whatever the server returns at build time is executed with no signature "
                f"check, no version pin, and no record of what ran. A compromise of that "
                f"host — or anyone able to intercept the request — becomes code execution "
                f"inside your image.\n\n"
                f"Download to a file, verify a known checksum, then execute it."
            ),
            raw_data={"dockerfile": relative, "occurrences": entries[:20]},
            mitre_tactic="Execution",
            mitre_technique="T1059.004",
            asset_path=relative,
            confidence_score=0.95,
            tags=["container", "remote_execution", "supply_chain", "devsecops"],
        )

    @staticmethod
    def _baked_secret_finding(relative: str, entries: list[dict]) -> AgentFinding:
        listed = "\n".join(
            f"  • line {e['line']}: {e['variable']} ({e['length']} characters)" for e in entries[:10]
        )
        return AgentFinding(
            finding_type="exposed_secret",
            severity="high",
            title=f"Credential baked into an image layer: {relative}",
            description=(
                f"'{relative}' assigns credential-shaped values in ENV or ARG "
                f"instructions:\n\n{listed}\n\n"
                f"Values set this way are recorded in the image's layer metadata and "
                f"survive into the published image — including if a later instruction "
                f"unsets them. Anyone who can pull the image can read them with "
                f"'docker history'.\n\n"
                f"Use BuildKit secret mounts for build-time credentials, and inject "
                f"runtime configuration through the orchestrator rather than the image.\n\n"
                f"The values themselves are not recorded in this finding."
            ),
            raw_data={"dockerfile": relative, "variables": entries[:20]},
            mitre_tactic="Credential Access",
            mitre_technique="T1552.001",
            asset_path=relative,
            confidence_score=0.8,
            tags=["container", "secret", "devsecops"],
        )

    @staticmethod
    def _root_user_finding(relative: str) -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="medium",
            title=f"Container runs as root: {relative}",
            description=(
                f"'{relative}' contains no USER instruction switching to a non-root "
                f"account, so the container's main process runs as root.\n\n"
                f"Root inside a container is not the isolation boundary people often "
                f"assume: it widens the impact of any code execution flaw in the "
                f"application, and turns a container escape into host root. Create an "
                f"unprivileged user and switch to it before the entrypoint."
            ),
            raw_data={"dockerfile": relative},
            mitre_tactic="Privilege Escalation",
            mitre_technique="T1611",
            asset_path=relative,
            confidence_score=0.9,
            tags=["container", "hardening", "devsecops"],
        )
