"""
Repository URL scanning — validation, SSRF control, and the scan endpoint.

Most of what matters is what the validator refuses: anything that is not one of
three public providers over https with no embedded credentials. That allowlist
is the SSRF control — localhost, private IPs, IPv6 loopback, internal hostnames,
and file:// are all rejected because the host is simply not on the list. The
endpoint tests then pin that an accepted URL flows through the same pipeline as
every other scan, with the clone mocked so no network or git is required.
"""
from __future__ import annotations

from pathlib import Path
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.core.supervisor import get_supervisor
from app.database import get_db
from app.main import app
from app.services.repository_url import (
    CloneResult,
    RepositoryUrlError,
    validate_ref,
    validate_repository_url,
)
from tests.factories import PASSWORD, seed_org, seed_user


# ======================================================================
# URL validation / SSRF
# ======================================================================

@pytest.mark.parametrize(
    "url,host",
    [
        ("https://github.com/acme/project", "github.com"),
        ("https://gitlab.com/acme/project", "gitlab.com"),
        ("https://bitbucket.org/acme/project", "bitbucket.org"),
        ("https://github.com/acme/project.git", "github.com"),
        ("https://github.com/acme/project/", "github.com"),
    ],
)
def test_valid_provider_urls_are_accepted(url, host):
    target = validate_repository_url(url)
    assert target.host == host
    assert target.owner == "acme"
    assert target.name == "project"
    # git is only ever handed the rebuilt URL, never the caller's raw string.
    assert target.clone_url == f"https://{host}/acme/project.git"


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/acme/project",          # not https
        "file:///etc/passwd",                       # file protocol
        "https://localhost/acme/project",           # localhost
        "https://127.0.0.1/acme/project",           # loopback v4
        "https://[::1]/acme/project",               # loopback v6
        "https://10.0.0.5/acme/project",            # private IP
        "https://169.254.169.254/latest/meta",      # cloud metadata SSRF
        "https://gitlab.internal/acme/project",     # internal hostname
        "https://github.com.evil.com/acme/project", # allowlist bypass attempt
        "https://user:pass@github.com/acme/project",# embedded credentials
        "https://github.com@127.0.0.1/acme/project",# credential masquerade
        "https://github.com:8080/acme/project",     # non-standard port
        "https://github.com/acme",                  # missing repo
        "not-a-url",                                 # malformed
        "",                                          # empty
    ],
)
def test_disallowed_urls_are_refused(url):
    with pytest.raises(RepositoryUrlError):
        validate_repository_url(url)


@pytest.mark.parametrize("ref", ["main", "master", "develop", "feature/login", "release-1.2", "a1b2c3d4"])
def test_valid_refs_are_accepted(ref):
    assert validate_ref(ref) == ref


@pytest.mark.parametrize("ref", ["--upload-pack=evil", "../../etc", "a b", "$(whoami)", "a;rm -rf /"])
def test_dangerous_refs_are_refused(ref):
    with pytest.raises(RepositoryUrlError):
        validate_ref(ref)


def test_empty_ref_is_none():
    assert validate_ref("") is None
    assert validate_ref(None) is None


# ======================================================================
# Endpoint
# ======================================================================

class StubGitHubAgent(BaseAgent):
    agent_type = "github"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        assert task.payload.get("repo_paths"), "the endpoint must pass the cloned path"
        yield AgentFinding(
            finding_type="hardcoded_secret",
            severity="high",
            title="Hardcoded credential detected",
            description="A secret was found committed in the repository.",
            asset_path="config/settings.py",
            confidence_score=0.95,
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


@pytest_asyncio.fixture
async def db_override(db_session):
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(db_override) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def analyst(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    return await seed_user(db_session, org, "analyst@acme.test", "analyst")


async def _token(client: AsyncClient, email: str) -> str:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _register(agent: BaseAgent):
    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(agent)


def _fake_clone(monkeypatch):
    """Replace the real git clone with one that writes a file into the workspace."""

    def clone(target, ref, dest: Path):
        (dest / "config").mkdir(parents=True, exist_ok=True)
        (dest / "config" / "settings.py").write_text("PASSWORD = 'hunter2'\n")
        return CloneResult(file_count=1, total_bytes=32)

    monkeypatch.setattr("app.api.v1.endpoints.scans.clone_repository", clone)


@pytest.mark.asyncio
async def test_a_valid_url_scan_runs_the_pipeline(client, analyst, monkeypatch):
    _register(StubGitHubAgent())
    _fake_clone(monkeypatch)
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/repository/url",
            json={"repository_url": "https://github.com/acme/project", "ref": "main", "profile": "full"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["findings_ingested"] >= 1
        assert body["repository"]["name"] == "project"
        assert body["repository"]["owner"] == "acme"
        assert body["repository"]["provider"] == "github.com"
        assert body["repository"]["ref"] == "main"
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_an_unsupported_url_is_a_422(client, analyst):
    _register(StubGitHubAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/repository/url",
            json={"repository_url": "https://gitlab.internal/acme/project"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 422, r.text
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_a_clone_failure_is_a_controlled_422(client, analyst, monkeypatch):
    _register(StubGitHubAgent())

    def failing_clone(target, ref, dest):
        raise RepositoryUrlError("Repository not found. Check the URL and that it is public.")

    monkeypatch.setattr("app.api.v1.endpoints.scans.clone_repository", failing_clone)
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/repository/url",
            json={"repository_url": "https://github.com/acme/does-not-exist"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 422, r.text
        assert "not found" in r.json()["detail"].lower()
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_url_scan_requires_authentication(client, analyst):
    r = await client.post(
        "/api/v1/scans/repository/url",
        json={"repository_url": "https://github.com/acme/project"},
    )
    assert r.status_code == 401, r.text


@pytest.mark.asyncio
async def test_a_readonly_user_cannot_url_scan(client, analyst, db_session):
    _register(StubGitHubAgent())
    try:
        from sqlalchemy import select

        from app.models.organization import Organization

        org_row = (
            await db_session.execute(
                select(Organization).where(Organization.id == analyst.organization_id)
            )
        ).scalar_one()
        await seed_user(db_session, org_row, "readonly@acme.test", "readonly")

        token = await _token(client, "readonly@acme.test")
        r = await client.post(
            "/api/v1/scans/repository/url",
            json={"repository_url": "https://github.com/acme/project"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 403, r.text
    finally:
        get_supervisor()._registry.clear()
