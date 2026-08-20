from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time

import pytest

from app.agents.github.agent import GitHubAgent
from app.agents.github.scanners.base import (
    is_probably_test_or_example,
    redact,
    tracked_files,
)
from app.agents.github.scanners.containers import ContainerScanner
from app.agents.github.scanners.dependencies import DependencyScanner
from app.agents.github.scanners.secrets import SecretScanner
from app.agents.github.scanners.workflows import WorkflowScanner
from app.agents.scanner_base import ScannerContext
from app.agents.windows_api import get_windows_api
from app.core.base_agent import AgentTask


def _ctx(repo: str, **options) -> ScannerContext:
    return ScannerContext(
        windows_api=get_windows_api(), scan_type="quick",
        options={"repo_paths": [str(repo)], **options},
    )


async def _run(scanner, repo, **options) -> list:
    return [f async for f in scanner.scan(_ctx(repo, **options))]


# ----------------------------------------------------------------------
# Redaction — the property that keeps the scanner from widening the exposure
# ----------------------------------------------------------------------

def test_redaction_never_reveals_the_credential():
    secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    masked = redact(secret)

    assert secret not in masked
    assert masked.startswith("ghp_")
    assert str(len(secret)) in masked


def test_short_values_are_fully_masked():
    assert set(redact("abc123")) == {"*"}


def test_empty_value_redacts_to_empty():
    assert redact("") == ""


@pytest.mark.asyncio
async def test_no_finding_ever_contains_the_raw_secret(tmp_path):
    """A tool that copies live secrets into its own records has made things worse."""
    secret = "ghp_" + "b7Qx9Kz2Mn4Pv6Rt8Wy1Ac3Ef5Gh7Jk9Lm2"
    (tmp_path / "config.py").write_text(f'GITHUB_TOKEN = "{secret}"\n', encoding="utf-8")

    findings = await _run(SecretScanner(), tmp_path)
    assert findings, "the token should be detected"

    for finding in findings:
        blob = finding.title + finding.description + json.dumps(finding.raw_data, default=str)
        assert secret not in blob, "the raw credential leaked into the finding"


# ----------------------------------------------------------------------
# Provider patterns
# ----------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content,expected",
    [
        ('key = "AKIAIOSFODNN7EXAMPLE"', "AWS access key ID"),
        ('t = "ghp_b7Qx9Kz2Mn4Pv6Rt8Wy1Ac3Ef5Gh7Jk9Lm2X"', "GitHub personal access token"),
        ('k = "' + "sk_live_" + '4eC39HqLyjWDarjtT1zdp7dcABCDEFGH"', "Stripe secret key"),
        # Google keys are exactly 39 characters: "AIza" plus 35.
        ('g = "AIzaSyD-abcdefghijklmnopqrstuvwxyz01234"', "Google API key"),
        ('a = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345"', "Anthropic API key"),
        ('n = "npm_abcdefghijklmnopqrstuvwxyz0123456789"', "npm access token"),
        ('u = "postgresql://admin:Str0ngP4ss@db.internal:5432/prod"',
         "Database connection string with credentials"),
    ],
)
async def test_provider_credentials_are_detected(tmp_path, content, expected):
    (tmp_path / "app.py").write_text(content + "\n", encoding="utf-8")
    findings = await _run(SecretScanner(), tmp_path)
    assert any(expected in f.title for f in findings), (
        f"expected '{expected}', got: {[f.title for f in findings]}"
    )


# ----------------------------------------------------------------------
# False positives — the failure mode that gets scanners switched off
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_source_code_handling_secrets_is_not_reported(tmp_path):
    """
    Regression: scanning this project reported its own source, because
    `secret_key = derive(x)` matches a credential-assignment shape. Code that
    handles credentials does not contain them.
    """
    (tmp_path / "crypto.py").write_text(
        "\n".join(
            [
                "def encrypt(public_key, plaintext):",
                "    shared_secret = kem.encaps(public_key)",
                "    secret_key = derive_data_key(shared_secret)",
                "    api_key = os.environ['API_KEY']",
                "    password = config.get('password')",
                "    client_secret = self.settings.client_secret",
                "    return aead.encrypt(secret_key, plaintext)",
            ]
        ),
        encoding="utf-8",
    )
    findings = await _run(SecretScanner(), tmp_path)
    assert findings == [], f"false positives on source code: {[f.title for f in findings]}"


@pytest.mark.asyncio
async def test_pem_header_in_source_is_not_a_private_key(tmp_path):
    """
    Regression: any code that parses PEM contains the header string, including
    this scanner. A real key has base64 body after the header.
    """
    (tmp_path / "parser.py").write_text(
        '_MARKERS = ("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----")\n',
        encoding="utf-8",
    )
    findings = await _run(SecretScanner(), tmp_path)
    assert not [f for f in findings if "Private key" in f.title]


@pytest.mark.asyncio
async def test_an_actual_private_key_is_detected(tmp_path):
    """The same scanner must still catch a real key block."""
    body = "\n".join(["MIIEowIBAAKCAQEAx7Qm9Zk2Lp4Nv6Rt8Wy1Ac3Ef5Gh7Jk9Lm2Pq4St6Uv8Wx0Yz" for _ in range(3)])
    (tmp_path / "id_rsa").write_text(
        f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    findings = await _run(SecretScanner(), tmp_path)
    assert any("Private key" in f.title for f in findings)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "line",
    [
        'SECRET_KEY = "changeme"',
        'API_KEY = "your-api-key-here"',
        'PASSWORD = "<INSERT_PASSWORD>"',
        'TOKEN = "${VAULT_TOKEN}"',
        'password = "xxxxxxxxxxxxxxxx"',
        'SECRET = "aaaaaaaaaaaaaaaaaaaa"',
    ],
)
async def test_placeholder_values_are_not_reported(tmp_path, line):
    (tmp_path / "config.env").write_text(line + "\n", encoding="utf-8")
    findings = await _run(SecretScanner(), tmp_path)
    assert findings == [], f"placeholder reported as a secret: {line}"


@pytest.mark.asyncio
async def test_lock_files_and_dependency_trees_are_skipped(tmp_path):
    """High-entropy hashes in lock files are not credentials."""
    (tmp_path / "package-lock.json").write_text(
        '{"integrity": "sha512-b7Qx9Kz2Mn4Pv6Rt8Wy1Ac3Ef5Gh7Jk9Lm2Pq4St6Uv8Wx0Yz"}', encoding="utf-8"
    )
    node_modules = tmp_path / "node_modules" / "pkg"
    node_modules.mkdir(parents=True)
    (node_modules / "index.js").write_text(
        'const k = "AKIAIOSFODNN7EXAMPLE";', encoding="utf-8"
    )

    findings = await _run(SecretScanner(), tmp_path)
    assert findings == []


@pytest.mark.asyncio
async def test_test_fixtures_are_downgraded_not_suppressed(tmp_path):
    """A real credential does sometimes reach a test file."""
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_auth.py").write_text(
        'TOKEN = "ghp_b7Qx9Kz2Mn4Pv6Rt8Wy1Ac3Ef5Gh7Jk9Lm2X"\n', encoding="utf-8"
    )

    findings = await _run(SecretScanner(), tmp_path)
    assert findings, "must still be reported"
    finding = findings[0]
    assert finding.severity == "medium", "downgraded from critical"
    assert finding.confidence_score < 0.6
    assert "test_or_example" in finding.tags
    assert "low_confidence" in finding.tags


def test_path_classification():
    assert is_probably_test_or_example("backend/tests/test_x.py") is True
    assert is_probably_test_or_example("src/fixtures/data.json") is True
    assert is_probably_test_or_example(".env.example") is True
    assert is_probably_test_or_example("backend/app/main.py") is False


# ----------------------------------------------------------------------
# Git awareness — an uncommitted secret was never distributed
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_untracked_secret_is_not_treated_as_a_repository_leak(tmp_path):
    """
    A .env holding real credentials and excluded by .gitignore is correct
    practice. Reporting it as a critical repository exposure would flag every
    developer doing the right thing.
    """
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, timeout=30)
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / ".env").write_text(
        'GROQ_API_KEY=gsk_b7Qx9Kz2Mn4Pv6Rt8Wy1Ac3Ef5Gh7Jk9Lm2Pq4St6Uv8Wx0\n', encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", ".gitignore"], check=True, timeout=30)

    findings = await _run(SecretScanner(), tmp_path)
    groq = [f for f in findings if "Groq" in f.title]
    assert groq, "the credential should still be reported"
    assert groq[0].severity == "medium", "downgraded from critical: never committed"
    assert "not_committed" in groq[0].tags
    assert groq[0].raw_data["committed_to_git"] is False


@pytest.mark.asyncio
async def test_committed_secret_keeps_full_severity(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, timeout=30)
    (tmp_path / "settings.py").write_text(
        'GROQ_API_KEY = "gsk_b7Qx9Kz2Mn4Pv6Rt8Wy1Ac3Ef5Gh7Jk9Lm2Pq4St6Uv8Wx0"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "settings.py"], check=True, timeout=30)

    findings = await _run(SecretScanner(), tmp_path)
    groq = [f for f in findings if "Groq" in f.title]
    assert groq and groq[0].severity == "critical"
    assert groq[0].raw_data["committed_to_git"] is True
    assert "rotat" in groq[0].description.lower()


def test_tracked_files_returns_none_outside_a_repository(tmp_path):
    """None means unknown; treating it as 'nothing tracked' would hide findings."""
    assert tracked_files(str(tmp_path)) is None


# ----------------------------------------------------------------------
# GitHub Actions workflows
# ----------------------------------------------------------------------

def _workflow(tmp_path, content: str) -> None:
    directory = tmp_path / ".github" / "workflows"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "ci.yml").write_text(content, encoding="utf-8")


@pytest.mark.asyncio
async def test_unpinned_actions_are_reported(tmp_path):
    _workflow(tmp_path, """
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-vendor/deploy-action@main
""")
    findings = await _run(WorkflowScanner(), tmp_path)
    unpinned = [f for f in findings if "not pinned" in f.title]
    assert unpinned
    assert unpinned[0].raw_data["unpinned_count"] == 2
    assert unpinned[0].raw_data["third_party_count"] == 1
    assert unpinned[0].severity == "high"


@pytest.mark.asyncio
async def test_sha_pinned_actions_are_accepted(tmp_path):
    _workflow(tmp_path, """
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608
      - uses: ./.github/actions/local
      - run: echo done
""")
    findings = await _run(WorkflowScanner(), tmp_path)
    assert not [f for f in findings if "not pinned" in f.title]


@pytest.mark.asyncio
async def test_script_injection_through_untrusted_context(tmp_path):
    _workflow(tmp_path, """
name: CI
on: [issue_comment]
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "Title: ${{ github.event.issue.title }}"
""")
    findings = await _run(WorkflowScanner(), tmp_path)
    injection = [f for f in findings if f.finding_type == "code_injection"]
    assert injection
    assert injection[0].severity == "critical"
    assert "before" in injection[0].description


@pytest.mark.asyncio
async def test_unparseable_workflow_is_reported_not_skipped(tmp_path):
    """
    An unanalyzed workflow produces no findings, which is indistinguishable
    from a clean one. That is the failure mode a scanner can least afford.
    """
    _workflow(tmp_path, "name: CI\non: [push]\njobs:\n  build:\n    steps:\n   bad indent: [\n")

    findings = await _run(WorkflowScanner(), tmp_path)
    gaps = [f for f in findings if "could not be parsed" in f.title]
    assert gaps, "a malformed workflow must be surfaced"
    assert "coverage_gap" in gaps[0].tags


@pytest.mark.asyncio
async def test_safe_context_interpolation_is_not_flagged(tmp_path):
    """github.sha and secrets are not attacker-controlled."""
    _workflow(tmp_path, """
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Building ${{ github.sha }} on ${{ github.ref }}"
""")
    findings = await _run(WorkflowScanner(), tmp_path)
    assert not [f for f in findings if f.finding_type == "code_injection"]


@pytest.mark.asyncio
async def test_pwn_request_pattern_is_critical(tmp_path):
    _workflow(tmp_path, """
name: CI
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install && npm test
""")
    findings = await _run(WorkflowScanner(), tmp_path)
    pwn = [f for f in findings if "pull_request_target" in f.title]
    assert pwn and pwn[0].severity == "critical"


@pytest.mark.asyncio
async def test_pull_request_target_without_checkout_is_fine(tmp_path):
    _workflow(tmp_path, """
name: Label
on: pull_request_target
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@8ade135a41bc03ea155e62e844d188df1ea18608
""")
    findings = await _run(WorkflowScanner(), tmp_path)
    assert not [f for f in findings if "pull_request_target" in f.title]


@pytest.mark.asyncio
async def test_repository_without_workflows_yields_nothing(tmp_path):
    assert await _run(WorkflowScanner(), tmp_path) == []


# ----------------------------------------------------------------------
# Dependencies
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unpinned_python_requirements(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "fastapi==0.115.0\nrequests>=2.0\nflask\n# a comment\n", encoding="utf-8"
    )
    findings = await _run(DependencyScanner(), tmp_path)
    unpinned = [f for f in findings if "unpinned" in f.title]
    assert unpinned
    assert unpinned[0].raw_data["unpinned_count"] == 2
    assert unpinned[0].raw_data["total_dependencies"] == 3


@pytest.mark.asyncio
async def test_direct_url_dependency_is_high(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "somepkg @ git+https://github.com/someone/pkg@main\n", encoding="utf-8"
    )
    findings = await _run(DependencyScanner(), tmp_path)
    direct = [f for f in findings if "direct URL" in f.title]
    assert direct and direct[0].severity == "high"


@pytest.mark.asyncio
async def test_npm_floating_ranges_and_missing_lockfile(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^18.0.0", "left-pad": "1.3.0"}}),
        encoding="utf-8",
    )
    findings = await _run(DependencyScanner(), tmp_path)
    assert [f for f in findings if "unpinned npm" in f.title]
    assert [f for f in findings if "no lock file" in f.title]


@pytest.mark.asyncio
async def test_advisory_matching_uses_supplied_intelligence(tmp_path):
    (tmp_path / "requirements.txt").write_text("evil-package==1.0.0\nfastapi==0.115.0\n", encoding="utf-8")
    findings = await _run(
        DependencyScanner(), tmp_path, advisories={"evil-package": "known backdoored release"}
    )
    advisory = [f for f in findings if f.finding_type == "vulnerable_dependency"]
    assert advisory and advisory[0].severity == "critical"
    assert "backdoored" in advisory[0].description


# ----------------------------------------------------------------------
# Containers
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dockerfile_hardening_issues(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM python:latest",
                "RUN curl -sSL https://example.com/install.sh | sh",
                "ENV API_TOKEN=b7Qx9Kz2Mn4Pv6Rt8Wy1Ac3Ef5Gh7Jk",
                "CMD [\"python\", \"app.py\"]",
            ]
        ),
        encoding="utf-8",
    )
    titles = " | ".join(f.title for f in await _run(ContainerScanner(), tmp_path))
    assert "not pinned to a digest" in titles
    assert "piped directly to a shell" in titles
    assert "baked into an image layer" in titles
    assert "runs as root" in titles


@pytest.mark.asyncio
async def test_hardened_dockerfile_is_quiet(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM python:3.12-slim@sha256:"
                "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
                "RUN useradd -m appuser",
                "USER appuser",
                "CMD [\"python\", \"app.py\"]",
            ]
        ),
        encoding="utf-8",
    )
    assert await _run(ContainerScanner(), tmp_path) == []


@pytest.mark.asyncio
async def test_placeholder_env_values_are_not_baked_secrets(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM scratch\nUSER nobody\nENV API_KEY=${BUILD_API_KEY}\nENV TOKEN=changeme\n",
        encoding="utf-8",
    )
    assert not [f for f in await _run(ContainerScanner(), tmp_path) if "baked" in f.title]


# ----------------------------------------------------------------------
# Agent wiring
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_health_check_states_scope_limits():
    health = await GitHubAgent().health_check()
    assert health["healthy"] is True
    assert health["scanners_total"] == 5
    # Stated so an absence of branch-protection findings is not read as coverage.
    assert health["github_api_checks"] is False
    assert health["secrets_redacted"] is True


def test_scanner_selection():
    agent = GitHubAgent()
    assert {s.name for s in agent._select_scanners(["secrets"])} == {"secrets"}
    assert len(agent._select_scanners(["nope"])) == 5
    assert len(agent._select_scanners(None)) == 5


@pytest.mark.asyncio
async def test_scan_does_not_block_the_event_loop(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")
    agent = GitHubAgent()
    ticks = 0
    stop = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    beat = asyncio.create_task(heartbeat())
    started = time.monotonic()
    findings = [
        f
        async for f in agent.execute(
            AgentTask(agent_type="github", payload={"repo_paths": [str(tmp_path)]})
        )
    ]
    elapsed = time.monotonic() - started
    stop.set()
    await beat

    expected_minimum = min(20, max(1, int(elapsed / 0.05)))
    assert ticks >= expected_minimum, (
        f"event loop appears blocked: {ticks} ticks over {elapsed:.1f}s "
        f"producing {len(findings)} finding(s)"
    )


@pytest.mark.asyncio
async def test_nonexistent_repository_path_is_handled(tmp_path):
    agent = GitHubAgent()
    findings = [
        f
        async for f in agent.execute(
            AgentTask(
                agent_type="github",
                payload={"repo_paths": [str(tmp_path / "does-not-exist")]},
            )
        )
    ]
    assert findings == []
