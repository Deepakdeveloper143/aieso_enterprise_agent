from __future__ import annotations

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

try:
    import yaml

    YAML_AVAILABLE = True
except Exception as exc:  # pragma: no cover - depends on install environment
    yaml = None  # type: ignore[assignment]
    YAML_AVAILABLE = False
    logger.warning("Workflow parsing unavailable: %s", exc)

_WORKFLOW_DIR = os.path.join(".github", "workflows")
_WORKFLOW_EXTENSIONS = (".yml", ".yaml")

# A 40-character hex SHA is the only immutable way to reference an action.
# Tags and branches are mutable: whoever controls the action repository can
# move them, and every workflow pinned to a tag picks up the change silently.
_SHA_PIN = re.compile(r"^[0-9a-f]{40}$")

# Contexts an external contributor can influence. Interpolating them into a
# shell step is command injection with the runner's privileges.
_ATTACKER_CONTROLLED = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.head_commit.message",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.head_ref",
)

_EXPRESSION = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")

# Actions from these owners are maintained by GitHub itself. Still worth
# pinning, but a materially different trust proposition to a random account.
_FIRST_PARTY_OWNERS: frozenset[str] = frozenset({"actions", "github"})


class WorkflowScanner(BaseScanner):
    """
    Analyzes GitHub Actions workflows for supply-chain and injection risk.

    CI is the highest-value target in most repositories: it holds deployment
    credentials, runs on every push, and executes third-party code by
    reference. A compromised action is a compromised release pipeline.
    """

    name = "workflows"
    description = "GitHub Actions workflow security analysis"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        if not YAML_AVAILABLE:
            logger.warning("Skipping workflow scan: PyYAML is unavailable")
            return

        for root in resolve_repo_paths(ctx):
            for finding in await self.run_blocking(self._scan_repo, root):
                yield finding

    def _scan_repo(self, root: str) -> list[AgentFinding]:
        workflow_dir = os.path.join(root, _WORKFLOW_DIR)
        if not os.path.isdir(workflow_dir):
            return []

        findings: list[AgentFinding] = []
        try:
            entries = sorted(os.listdir(workflow_dir))
        except OSError as exc:
            logger.debug("Cannot list %s: %s", workflow_dir, exc)
            return []

        for entry in entries:
            if not entry.lower().endswith(_WORKFLOW_EXTENSIONS):
                continue
            path = os.path.join(workflow_dir, entry)
            relative = os.path.relpath(path, root).replace("\\", "/")

            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    raw = handle.read()
                document = yaml.safe_load(raw)
            except OSError as exc:
                logger.warning("Cannot read workflow %s: %s", relative, exc)
                continue
            except yaml.YAMLError as exc:
                # Skipping silently would make an unreadable workflow
                # indistinguishable from a clean one, which is the failure mode
                # a security scanner can least afford.
                findings.append(self._unparseable_finding(relative, exc))
                continue

            if not isinstance(document, dict):
                findings.append(self._unparseable_finding(relative, "not a YAML mapping"))
                continue

            findings.extend(self._analyze(document, relative, raw))

        return findings

    # ------------------------------------------------------------------

    def _analyze(self, document: dict, relative: str, raw: str) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        # "on" is parsed by YAML 1.1 as the boolean True, which is a classic
        # trap when reading workflow files programmatically.
        triggers = document.get("on", document.get(True, {}))
        trigger_names = self._trigger_names(triggers)

        unpinned: list[dict[str, Any]] = []
        injectable: list[dict[str, Any]] = []

        for job_name, job in (document.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            for index, step in enumerate(job.get("steps") or []):
                if not isinstance(step, dict):
                    continue

                uses = step.get("uses")
                if isinstance(uses, str):
                    detail = self._check_pinning(uses)
                    if detail:
                        unpinned.append({"job": job_name, "step": index, **detail})

                run = step.get("run")
                if isinstance(run, str):
                    for expression in self._injectable_expressions(run):
                        injectable.append(
                            {"job": job_name, "step": index, "expression": expression}
                        )

        if unpinned:
            findings.append(self._unpinned_finding(relative, unpinned))
        if injectable:
            findings.append(self._injection_finding(relative, injectable, trigger_names))

        pwn_request = self._check_pwn_request(document, trigger_names)
        if pwn_request:
            findings.append(self._pwn_request_finding(relative, pwn_request, trigger_names))

        permissions_finding = self._check_permissions(document, relative, trigger_names)
        if permissions_finding:
            findings.append(permissions_finding)

        return findings

    @staticmethod
    def _trigger_names(triggers: Any) -> list[str]:
        if isinstance(triggers, str):
            return [triggers]
        if isinstance(triggers, list):
            return [str(t) for t in triggers]
        if isinstance(triggers, dict):
            return [str(k) for k in triggers]
        return []

    @staticmethod
    def _check_pinning(uses: str) -> Optional[dict[str, Any]]:
        """Return details when an action reference is mutable."""
        # Local (./path) and container (docker://) references are not fetched
        # from a third-party repository at run time.
        if uses.startswith("./") or uses.startswith("docker://"):
            return None
        if "@" not in uses:
            return {"uses": uses, "reference": "", "kind": "missing"}

        action, _, reference = uses.partition("@")
        if _SHA_PIN.match(reference.strip()):
            return None

        owner = action.split("/")[0].lower()
        return {
            "uses": uses,
            "action": action,
            "reference": reference,
            "kind": "tag_or_branch",
            "first_party": owner in _FIRST_PARTY_OWNERS,
        }

    @staticmethod
    def _injectable_expressions(script: str) -> list[str]:
        found: list[str] = []
        for match in _EXPRESSION.finditer(script):
            expression = match.group(1).strip()
            normalized = expression.replace(" ", "")
            if any(context in normalized for context in _ATTACKER_CONTROLLED):
                found.append(expression)
        return found

    @staticmethod
    def _check_pwn_request(document: dict, triggers: list[str]) -> Optional[dict[str, Any]]:
        """
        Detect pull_request_target combined with a checkout of the PR head.

        pull_request_target runs with repository secrets and write permissions,
        but against the base repository. Explicitly checking out the pull
        request's head brings untrusted code into that privileged context.
        """
        if "pull_request_target" not in triggers:
            return None

        for job_name, job in (document.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                uses = str(step.get("uses") or "")
                if not uses.startswith("actions/checkout"):
                    continue
                ref = str((step.get("with") or {}).get("ref") or "")
                if "head" in ref.lower() or "event.pull_request" in ref.lower():
                    return {"job": job_name, "ref": ref}
        return None

    def _check_permissions(
        self, document: dict, relative: str, triggers: list[str]
    ) -> Optional[AgentFinding]:
        permissions = document.get("permissions")

        # An explicit write-all grant hands every job full repository access.
        if permissions == "write-all" or (
            isinstance(permissions, dict)
            and any(str(v).lower() == "write" for v in permissions.values())
            and len(permissions) > 4
        ):
            return AgentFinding(
                finding_type="misconfiguration",
                severity="medium",
                title=f"Workflow grants broad write permissions: {relative}",
                description=(
                    f"The workflow '{relative}' grants write access across the token's "
                    f"scopes.\n\nThe default GITHUB_TOKEN should be scoped to the minimum "
                    f"each job needs, because any step — including a third-party action — "
                    f"can use it. A workflow that only builds and tests rarely needs more "
                    f"than 'contents: read'."
                ),
                raw_data={"workflow": relative, "permissions": permissions},
                mitre_tactic="Privilege Escalation",
                mitre_technique="T1078",
                asset_path=relative,
                confidence_score=0.8,
                tags=["ci", "permissions", "devsecops"],
            )

        return None

    # ------------------------------------------------------------------

    @staticmethod
    def _unparseable_finding(relative: str, reason: Any) -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="low",
            title=f"Workflow could not be parsed: {relative}",
            description=(
                f"'{relative}' is not valid YAML and was not analyzed:\n\n"
                f"{str(reason)[:400]}\n\n"
                f"This is reported rather than skipped because an unanalyzed workflow "
                f"produces no findings, which is indistinguishable from a workflow with "
                f"no problems. Whatever this file does has not been reviewed by the "
                f"scanner — and if GitHub also cannot parse it, the workflow is not "
                f"running either."
            ),
            raw_data={"workflow": relative, "parse_error": str(reason)[:500]},
            asset_path=relative,
            confidence_score=1.0,
            tags=["ci", "coverage_gap", "devsecops"],
        )

    def _unpinned_finding(self, relative: str, unpinned: list[dict]) -> AgentFinding:
        third_party = [u for u in unpinned if not u.get("first_party")]
        severity = "high" if third_party else "medium"

        lines = "\n".join(
            f"  • {u['uses']} (job '{u['job']}', step {u['step']})" for u in unpinned[:15]
        )
        return AgentFinding(
            finding_type="supply_chain",
            severity=severity,
            title=f"Workflow actions are not pinned to a commit SHA: {relative}",
            description=(
                f"{len(unpinned)} action reference(s) in '{relative}' use a tag or branch "
                f"rather than a commit SHA:\n\n{lines}"
                + (f"\n  … and {len(unpinned) - 15} more" if len(unpinned) > 15 else "")
                + "\n\nTags and branches are mutable. Whoever controls the action's "
                "repository can move a tag to different code, and every workflow "
                "referencing it executes that code on the next run — with access to "
                "repository secrets. This is the mechanism behind several real "
                "supply-chain compromises, and it requires no access to your repository "
                "at all.\n\n"
                + (
                    f"{len(third_party)} of these are third-party actions, which carry the "
                    f"most risk. "
                    if third_party
                    else "All of these are GitHub-maintained actions, which is a lower "
                    "risk than a third-party account, though still mutable. "
                )
                + "Pin each reference to a full 40-character commit SHA, and use a tool "
                "such as Dependabot to keep the pins updated deliberately."
            ),
            raw_data={
                "workflow": relative,
                "unpinned_count": len(unpinned),
                "third_party_count": len(third_party),
                "references": unpinned[:30],
            },
            mitre_tactic="Initial Access",
            mitre_technique="T1195.001",
            asset_path=relative,
            confidence_score=1.0,
            tags=["ci", "supply_chain", "unpinned_action", "devsecops"],
        )

    def _injection_finding(
        self, relative: str, injectable: list[dict], triggers: list[str]
    ) -> AgentFinding:
        lines = "\n".join(
            f"  • ${{{{ {i['expression']} }}}} in job '{i['job']}', step {i['step']}"
            for i in injectable[:10]
        )
        return AgentFinding(
            finding_type="code_injection",
            severity="critical",
            title=f"Script injection through untrusted workflow context: {relative}",
            description=(
                f"The workflow '{relative}' interpolates attacker-controllable values "
                f"directly into shell commands:\n\n{lines}\n\n"
                f"These expressions are substituted into the script *before* the shell "
                f"runs, so their contents become part of the command. Anyone who can open "
                f"an issue or pull request can choose that content — a title containing "
                f"a shell metacharacter executes with the runner's privileges and access "
                f"to repository secrets.\n\n"
                f"Triggers on this workflow: {', '.join(triggers) or 'not specified'}.\n\n"
                f"Pass the value through an environment variable instead, and reference "
                f"it as \"$VARNAME\" so the shell treats it as data rather than code."
            ),
            raw_data={
                "workflow": relative,
                "expressions": injectable[:20],
                "triggers": triggers,
            },
            mitre_tactic="Execution",
            mitre_technique="T1059",
            asset_path=relative,
            confidence_score=0.9,
            tags=["ci", "script_injection", "devsecops"],
        )

    def _pwn_request_finding(
        self, relative: str, detail: dict, triggers: list[str]
    ) -> AgentFinding:
        return AgentFinding(
            finding_type="code_injection",
            severity="critical",
            title=f"pull_request_target checks out untrusted code: {relative}",
            description=(
                f"The workflow '{relative}' is triggered by pull_request_target and job "
                f"'{detail['job']}' checks out '{detail['ref']}'.\n\n"
                f"pull_request_target runs in the context of the base repository, with "
                f"access to secrets and a write-capable token — unlike pull_request, which "
                f"is deliberately unprivileged. Checking out the pull request's head brings "
                f"the contributor's code into that privileged context, so any build script, "
                f"test, or dependency hook in the fork executes with full repository "
                f"access.\n\n"
                f"This pattern is known as a 'pwn request' and is exploitable by anyone who "
                f"can open a pull request. Either use the pull_request trigger, or keep "
                f"pull_request_target without ever checking out untrusted code."
            ),
            raw_data={"workflow": relative, **detail, "triggers": triggers},
            mitre_tactic="Execution",
            mitre_technique="T1195.002",
            asset_path=relative,
            confidence_score=0.95,
            tags=["ci", "pwn_request", "supply_chain", "devsecops"],
        )
