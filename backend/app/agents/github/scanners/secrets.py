from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import AsyncIterator, Iterator, Optional

from app.agents.github.scanners.base import (
    BaseScanner,
    RepoFile,
    ScannerContext,
    is_probably_test_or_example,
    iter_repo_files,
    redact,
    resolve_repo_paths,
    shannon_entropy,
    tracked_files,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SecretPattern:
    name: str
    pattern: re.Pattern
    severity: str
    # A provider-issued credential with a distinctive prefix is a near-certain
    # match. A generic "looks like a password" rule is not, and is scored
    # accordingly so the two never carry the same weight.
    confidence: float
    description: str
    # Which capture group holds the credential, for redaction.
    secret_group: int = 0
    revocable_at: str = ""


# ----------------------------------------------------------------------
# High-confidence provider patterns.
#
# These match issued-credential formats with vendor-specific prefixes and
# fixed lengths. A match is close to conclusive, which is what justifies
# reporting them as critical.
# ----------------------------------------------------------------------

_PROVIDER_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        name="AWS access key ID",
        pattern=re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        severity="critical",
        confidence=0.95,
        description="An AWS access key identifier.",
        secret_group=1,
        revocable_at="AWS IAM console",
    ),
    SecretPattern(
        name="GitHub personal access token",
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
        severity="critical",
        confidence=0.98,
        description="A GitHub token, which may grant repository and organization access.",
        secret_group=1,
        revocable_at="GitHub developer settings",
    ),
    SecretPattern(
        name="GitHub fine-grained token",
        pattern=re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,255})\b"),
        severity="critical",
        confidence=0.98,
        description="A fine-grained GitHub personal access token.",
        secret_group=1,
        revocable_at="GitHub developer settings",
    ),
    SecretPattern(
        name="Slack token",
        pattern=re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        severity="critical",
        confidence=0.95,
        description="A Slack API token.",
        secret_group=1,
        revocable_at="Slack app management",
    ),
    SecretPattern(
        name="Stripe secret key",
        pattern=re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,})\b"),
        severity="critical",
        confidence=0.97,
        description="A Stripe secret key, which can move money on a live account.",
        secret_group=1,
        revocable_at="Stripe dashboard",
    ),
    SecretPattern(
        name="Google API key",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        severity="high",
        confidence=0.95,
        description="A Google API key.",
        secret_group=1,
        revocable_at="Google Cloud console",
    ),
    SecretPattern(
        name="OpenAI API key",
        pattern=re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b"),
        severity="critical",
        confidence=0.9,
        description="An OpenAI API key.",
        secret_group=1,
        revocable_at="OpenAI dashboard",
    ),
    SecretPattern(
        name="Anthropic API key",
        pattern=re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
        severity="critical",
        confidence=0.97,
        description="An Anthropic API key.",
        secret_group=1,
        revocable_at="Anthropic console",
    ),
    SecretPattern(
        name="Groq API key",
        pattern=re.compile(r"\b(gsk_[A-Za-z0-9]{40,})\b"),
        severity="critical",
        confidence=0.95,
        description="A Groq API key.",
        secret_group=1,
        revocable_at="Groq console",
    ),
    SecretPattern(
        name="Supabase service role key",
        pattern=re.compile(r"\b(sbp_[A-Za-z0-9]{40,})\b"),
        severity="critical",
        confidence=0.95,
        description="A Supabase access token.",
        secret_group=1,
        revocable_at="Supabase dashboard",
    ),
    SecretPattern(
        name="SendGrid API key",
        pattern=re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
        severity="high",
        confidence=0.97,
        description="A SendGrid API key.",
        secret_group=1,
        revocable_at="SendGrid settings",
    ),
    SecretPattern(
        name="Twilio API key",
        pattern=re.compile(r"\b(SK[0-9a-fA-F]{32})\b"),
        severity="high",
        confidence=0.85,
        description="A Twilio API key.",
        secret_group=1,
        revocable_at="Twilio console",
    ),
    SecretPattern(
        name="npm access token",
        pattern=re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        severity="critical",
        confidence=0.97,
        description="An npm token, which can publish packages under your account.",
        secret_group=1,
        revocable_at="npm account settings",
    ),
    SecretPattern(
        name="PyPI upload token",
        pattern=re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b"),
        severity="critical",
        confidence=0.98,
        description="A PyPI API token, which can publish packages under your account.",
        secret_group=1,
        revocable_at="PyPI account settings",
    ),
    SecretPattern(
        name="Private key block",
        # The header alone is not a key — it appears in any code that parses
        # PEM, including this scanner. Requiring base64 body on a following
        # line is what distinguishes a real key from a string constant.
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\r\n]+[A-Za-z0-9+/=\r\n]{64,})"
        ),
        severity="critical",
        confidence=0.98,
        description="A private key in PEM or OpenSSH format.",
        secret_group=1,
        revocable_at="the issuing certificate authority or key management system",
    ),
    SecretPattern(
        name="JSON Web Token",
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        severity="high",
        confidence=0.8,
        description="A JSON Web Token, which may be a live session or service credential.",
        secret_group=1,
    ),
    SecretPattern(
        name="Database connection string with credentials",
        pattern=re.compile(
            r"\b((?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp)://"
            r"[^:\s/]+:([^@\s/]{3,})@[^\s/]+)",
            re.IGNORECASE,
        ),
        severity="critical",
        confidence=0.9,
        description="A database URI with an embedded password.",
        secret_group=1,
        revocable_at="the database's user management",
    ),
)

# ----------------------------------------------------------------------
# Generic assignment patterns. Far weaker: these match the *shape* of a
# credential assignment rather than an issued credential, so they are gated
# behind an entropy check and reported at lower confidence.
# ----------------------------------------------------------------------

_GENERIC_ASSIGNMENT = re.compile(
    r"""(?P<key>[A-Za-z0-9_.\-]*(?:secret|passwd|password|token|api[_-]?key|
        access[_-]?key|private[_-]?key|client[_-]?secret|auth)[A-Za-z0-9_.\-]*)
        \s*[:=]\s*
        (?P<quote>['"]?)(?P<value>[^\s'",;]{12,120})(?P=quote)""",
    re.IGNORECASE | re.VERBOSE,
)

# Values that are obviously not live credentials. Matching any of these is a
# stronger signal than entropy, because developers write exactly these.
_PLACEHOLDER_VALUES: frozenset[str] = frozenset({
    "changeme", "change-me", "change_me", "your-secret-here", "yoursecrethere",
    "placeholder", "example", "test", "dummy", "sample", "none", "null",
    "todo", "fixme", "xxxxxxxxxxxx", "notarealsecret", "redacted",
    "your-api-key", "your_api_key", "yourapikey", "insert-key-here",
    "secret", "password", "mysecretpassword", "supersecret", "hunter2",
})

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "your-", "your_", "<", ">", "{{", "}}", "${", "%s", "xxx", "...",
    "example.com", "changeme", "placeholder", "dummy", "replace",
    "insert", "todo", "fixme", "n/a", "*****",
)

# Entropy floor for a generic match. Real keys are near-random; configuration
# values such as "postgres" or "localhost:5432" are not.
_GENERIC_ENTROPY_THRESHOLD = 3.5

_MAX_FINDINGS_PER_FILE = 20
_MAX_LINE_LENGTH = 2000

# Source files, where an assignment is usually code rather than configuration.
# `secret_key = generate()` names a variable; it does not contain a credential.
_CODE_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".rb",
    ".php", ".cs", ".cpp", ".c", ".h", ".hpp", ".swift", ".scala", ".sh",
    ".ps1", ".lua", ".pl", ".r", ".m", ".dart", ".ex", ".exs",
})

# Characters and tokens that mark a value as an expression rather than a
# literal credential.
_EXPRESSION_MARKERS: tuple[str, ...] = (
    "(", ")", "{", "}", "[", "]", "+", ",", "==", "!=", "=>", "->",
    "self.", "this.", "cls.", "::", "&&", "||",
)

_CODE_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


class SecretScanner(BaseScanner):
    """
    Detects credentials committed to a repository.

    Two tiers, deliberately kept distinct. Provider patterns match issued
    credential formats and are near-conclusive. Generic patterns match the
    shape of a credential assignment and are gated behind an entropy check and
    a placeholder filter, because that rule is what produces the noise that
    makes secret scanners get switched off.

    Discovered values are never stored in full: findings carry a redacted
    prefix and a length. A tool that copies live secrets into its own database
    and audit log has widened the exposure it was meant to report.
    """

    name = "secrets"
    description = "Committed credential detection"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for root in resolve_repo_paths(ctx):
            for finding in await self.run_blocking(self._scan_repo, root):
                yield finding

    def _scan_repo(self, root: str) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        # The same credential pasted into several files is one leak, not many.
        seen: set[tuple[str, str]] = set()
        tracked = tracked_files(root)

        for repo_file in iter_repo_files(root):
            content = repo_file.read_text()
            if content is None:
                continue
            # A secret in a file git does not track was never distributed. That
            # changes what the finding means, so it is resolved per file rather
            # than assumed.
            committed = tracked is None or repo_file.relative_path in tracked
            for finding in self._scan_content(repo_file, content, seen, committed):
                findings.append(finding)

        return findings

    def _scan_content(
        self,
        repo_file: RepoFile,
        content: str,
        seen: set[tuple[str, str]],
        committed: bool,
    ) -> Iterator[AgentFinding]:
        emitted = 0
        is_example = is_probably_test_or_example(repo_file.relative_path)
        is_code = repo_file.extension in _CODE_EXTENSIONS

        # Provider patterns run against the whole file: a PEM key block spans
        # lines, and a line-by-line scan cannot see its body.
        for pattern in _PROVIDER_PATTERNS:
            for match in pattern.pattern.finditer(content):
                secret = match.group(pattern.secret_group)
                if not secret:
                    continue
                key = (pattern.name, secret)
                if key in seen:
                    continue
                seen.add(key)
                emitted += 1
                line_number = content.count("\n", 0, match.start()) + 1
                yield self._to_finding(
                    repo_file,
                    line_number,
                    self._Match(pattern, secret, shannon_entropy(secret)),
                    is_example,
                    committed,
                )
                if emitted >= _MAX_FINDINGS_PER_FILE:
                    return

        for line_number, line in enumerate(content.splitlines(), start=1):
            if len(line) > _MAX_LINE_LENGTH:
                continue
            if emitted >= _MAX_FINDINGS_PER_FILE:
                return

            for match in self._match_generic(line, is_code):
                key = (match.pattern.name, match.secret)
                if key in seen:
                    continue
                seen.add(key)
                emitted += 1
                yield self._to_finding(repo_file, line_number, match, is_example, committed)
                if emitted >= _MAX_FINDINGS_PER_FILE:
                    return

    # ------------------------------------------------------------------

    @dataclass(frozen=True)
    class _Match:
        pattern: SecretPattern
        secret: str
        entropy: float

    def _match_generic(self, line: str, is_code: bool) -> Iterator["SecretScanner._Match"]:
        for match in _GENERIC_ASSIGNMENT.finditer(line):
            value = match.group("value")
            quoted = bool(match.group("quote"))

            if not self._is_plausible_secret(value):
                continue
            # In a source file an unquoted value is an expression, not a
            # literal — `secret_key = derive(x)` names a variable rather than
            # holding a credential. Requiring a string literal here is what
            # stops the scanner reporting every codebase that handles secrets,
            # including its own.
            if is_code and not quoted:
                continue
            if self._looks_like_code(value):
                continue

            entropy = shannon_entropy(value)
            if entropy < _GENERIC_ENTROPY_THRESHOLD:
                continue
            yield self._Match(
                pattern=SecretPattern(
                    name=f"Credential assigned to '{match.group('key')}'",
                    pattern=_GENERIC_ASSIGNMENT,
                    severity="high",
                    # Deliberately below every provider pattern: this is a
                    # shape match, not an identified credential.
                    confidence=0.55,
                    description=(
                        "A high-entropy value assigned to a name that suggests a credential."
                    ),
                ),
                secret=value,
                entropy=entropy,
            )

    @staticmethod
    def _looks_like_code(value: str) -> bool:
        """Whether a matched value is an expression rather than a literal."""
        if any(marker in value for marker in _EXPRESSION_MARKERS):
            return True
        # A bare identifier is a variable reference, not a credential.
        return bool(_CODE_IDENTIFIER.match(value)) and "." in value

    @staticmethod
    def _is_plausible_secret(value: str) -> bool:
        """Reject the placeholder values developers actually write."""
        if not value:
            return False
        lowered = value.strip().lower()

        if lowered in _PLACEHOLDER_VALUES:
            return False
        if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
            return False
        # A single repeated character has length but no entropy.
        if len(set(value)) < 5:
            return False
        # Environment variable indirection is the correct pattern, not a leak.
        if lowered.startswith(("os.environ", "process.env", "env.", "getenv")):
            return False
        return True

    def _to_finding(
        self,
        repo_file: RepoFile,
        line_number: int,
        match: "SecretScanner._Match",
        is_example: bool,
        committed: bool,
    ) -> AgentFinding:
        pattern = match.pattern
        severity = pattern.severity
        confidence = pattern.confidence

        notes: list[str] = []
        tags = ["secret", "devsecops", "supply_chain"]

        if not committed:
            # A credential in an untracked file is local configuration, which
            # is the correct place for it. Treating that as a repository leak
            # would flag every developer following the intended practice.
            severity = {"critical": "medium", "high": "low"}.get(severity, "low")
            tags.append("not_committed")
            notes.append(
                "This file is not tracked by git, so the credential has not been "
                "distributed through the repository — this is local configuration "
                "working as intended. It is reported because a live credential on "
                "disk still matters for endpoint compromise and for accidental "
                "staging later, but it is not a repository exposure."
            )

        if is_example:
            # Reported, but downgraded: a credential in a fixture is usually a
            # placeholder, and treating it as critical trains people to ignore
            # the scanner entirely.
            severity = "medium" if severity in ("critical", "high") else severity
            confidence = round(confidence * 0.5, 2)
            # low_confidence is what the pipeline's risk floor keys on, so these
            # stay queryable in the inventory without consuming an approval slot.
            tags.extend(["test_or_example", "low_confidence"])
            notes.append(
                "This path is conventionally a test fixture, example, or template, so "
                "the value is more likely a placeholder than a live credential. It is "
                "reported at reduced severity rather than suppressed, because real "
                "credentials do sometimes reach test files."
            )

        if committed:
            if pattern.revocable_at:
                notes.append(
                    f"If this credential is live, rotating it is the only remediation that "
                    f"works: revoke it at {pattern.revocable_at}. Removing the line does not "
                    f"help on its own, because the value remains in the repository's history "
                    f"and in every existing clone."
                )
            else:
                notes.append(
                    "If this credential is live, rotate it. Deleting the line is not "
                    "sufficient — the value persists in git history and in every clone."
                )

        return AgentFinding(
            finding_type="exposed_secret",
            severity=severity,
            title=f"{pattern.name} in {repo_file.relative_path}",
            description="\n\n".join(
                [
                    f"{pattern.description}\n\n"
                    f"Location: {repo_file.relative_path}:{line_number}\n"
                    f"Value: {redact(match.secret)}\n"
                    f"Entropy: {match.entropy:.2f}",
                    *notes,
                ]
            ),
            raw_data={
                # The full secret is never recorded here. Only its shape.
                "pattern": pattern.name,
                "file": repo_file.relative_path,
                "line": line_number,
                "redacted_value": redact(match.secret),
                "secret_length": len(match.secret),
                "entropy": round(match.entropy, 3),
                "is_test_or_example": is_example,
                "committed_to_git": committed,
                "revocable_at": pattern.revocable_at or None,
            },
            mitre_tactic="Credential Access",
            mitre_technique="T1552.001",
            asset_path=f"{repo_file.relative_path}:{line_number}",
            confidence_score=confidence,
            tags=tags,
        )
