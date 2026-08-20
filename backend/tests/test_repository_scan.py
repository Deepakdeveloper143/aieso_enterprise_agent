"""
Repository upload → DevSecOps scan.

The archive is untrusted input, so most of what matters here is what the
extractor refuses: traversal, absolute paths, empty and malformed archives. The
endpoint tests then pin that an accepted upload reaches the same finding
pipeline as every other scan, and that auth/RBAC gate it exactly like /scans/run.
"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.core.supervisor import get_supervisor
from app.database import get_db
from app.main import app
from app.services.repository_scan import ArchiveError, safe_extract_zip
from tests.factories import PASSWORD, seed_org, seed_user


def _zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buffer.getvalue()


# ======================================================================
# Extraction safety (the security surface)
# ======================================================================

def test_a_normal_archive_extracts(tmp_path: Path):
    data = _zip({"src/main.py": "print('hi')", "README.md": "# repo"})
    result = safe_extract_zip(data, tmp_path)

    assert result.file_count == 2
    assert (tmp_path / "src" / "main.py").read_text() == "print('hi')"


def test_a_traversal_entry_is_refused(tmp_path: Path):
    data = _zip({"../escape.txt": "owned"})
    with pytest.raises(ArchiveError):
        safe_extract_zip(data, tmp_path)
    # Nothing was written outside the root.
    assert not (tmp_path.parent / "escape.txt").exists()


def test_an_absolute_path_entry_is_refused(tmp_path: Path):
    # A POSIX-absolute name cannot be made relative to the extraction root.
    data = _zip({"/etc/passwd": "root:x:0:0"})
    with pytest.raises(ArchiveError):
        safe_extract_zip(data, tmp_path)


def test_an_empty_archive_is_refused(tmp_path: Path):
    with pytest.raises(ArchiveError):
        safe_extract_zip(_zip({}), tmp_path)


def test_a_malformed_archive_is_refused(tmp_path: Path):
    with pytest.raises(ArchiveError):
        safe_extract_zip(b"this is not a zip file", tmp_path)


# ======================================================================
# Endpoint
# ======================================================================

class StubGitHubAgent(BaseAgent):
    agent_type = "github"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        # It is handed a real extracted path; a real scanner would read it.
        assert task.payload.get("repo_paths"), "the endpoint must pass the extracted path"
        yield AgentFinding(
            finding_type="hardcoded_secret",
            severity="critical",
            title="Hardcoded credential detected",
            description="A secret was found committed in the repository.",
            asset_path="config/settings.py",
            confidence_score=0.98,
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
    return supervisor


@pytest.mark.asyncio
async def test_a_valid_repository_upload_runs_the_pipeline(client, analyst):
    _register(StubGitHubAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        data = _zip({"config/settings.py": "PASSWORD = 'hunter2'\n"})
        r = await client.post(
            "/api/v1/scans/repository",
            files={"file": ("my-project.zip", data, "application/zip")},
            data={"scan_type": "full"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["findings_ingested"] >= 1
        assert body["repository"]["name"] == "my-project"
        assert body["repository"]["file_count"] == 1
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_a_non_zip_upload_is_refused(client, analyst):
    _register(StubGitHubAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/repository",
            files={"file": ("notes.txt", b"hello", "text/plain")},
            data={"scan_type": "full"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 422, r.text
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_a_malformed_zip_is_a_422_not_a_crash(client, analyst):
    _register(StubGitHubAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/repository",
            files={"file": ("broken.zip", b"PK\x03\x04 not really", "application/zip")},
            data={"scan_type": "full"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 422, r.text
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_an_unauthenticated_upload_is_rejected(client, analyst):
    data = _zip({"a.py": "x = 1"})
    r = await client.post(
        "/api/v1/scans/repository",
        files={"file": ("repo.zip", data, "application/zip")},
        data={"scan_type": "full"},
    )
    assert r.status_code == 401, r.text


@pytest.mark.asyncio
async def test_a_readonly_user_cannot_scan_a_repository(client, analyst, db_session):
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
        data = _zip({"a.py": "x = 1"})
        r = await client.post(
            "/api/v1/scans/repository",
            files={"file": ("repo.zip", data, "application/zip")},
            data={"scan_type": "full"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 403, r.text
    finally:
        get_supervisor()._registry.clear()
