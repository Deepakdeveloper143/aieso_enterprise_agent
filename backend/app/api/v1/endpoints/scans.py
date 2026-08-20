from __future__ import annotations

import logging
import shutil
import tempfile
import uuid
from pathlib import Path
from typing import Any, Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    UploadFile,
    status,
)
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_permission, resolve_organization_id
from app.core.audit_engine import AuditEngine
from app.core.llm import get_llm_client
from app.core.permissions import Permission
from app.core.prompt_purify import get_prompt_purify
from app.core.supervisor import Supervisor, get_supervisor
from app.database import get_db
from app.exceptions import (
    AgentNotFoundError,
    AgentTimeoutError,
    AgentUnavailableError,
)
from app.models.scan import Scan
from app.services.analysis import AnalysisService
from app.services.finding_pipeline import FindingPipeline
from app.services.repository_scan import (
    MAX_UPLOAD_BYTES,
    ArchiveError,
    safe_extract_zip,
    safe_repository_name,
)
from app.services.repository_url import (
    RepositoryUrlError,
    clone_repository,
    validate_ref,
    validate_repository_url,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scans", tags=["scans"])


class RunScanRequest(BaseModel):
    # organization_id and initiated_by are taken from the authenticated token,
    # never the body, so a scan cannot be run against another tenant or
    # attributed to a different user.
    agent_type: str = "security"
    scan_type: str = Field(default="quick", pattern="^(quick|full|targeted)$")
    device_id: Optional[uuid.UUID] = None
    scanners: Optional[list[str]] = None
    options: dict[str, Any] = Field(default_factory=dict)
    min_workflow_severity: Optional[str] = Field(
        default=None, pattern="^(informational|low|medium|high|critical)$"
    )


def _build_pipeline(db: AsyncSession) -> FindingPipeline:
    return FindingPipeline(
        db=db,
        analysis=AnalysisService(llm=get_llm_client(), prompt_purify=get_prompt_purify()),
        audit=AuditEngine(db),
    )


@router.post("/run", status_code=status.HTTP_201_CREATED)
async def run_scan(
    body: RunScanRequest,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_RUN)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """
    Run a scan and drive every qualifying finding through the workflow to a
    pending approval. Returns pipeline counters, not raw findings.

    A crashed agent is reported, not hidden. `BaseAgent.run` returns whatever
    an agent yielded before it failed, which used to make this endpoint answer
    201 with zero findings — indistinguishable from a clean scan. For a
    security tool that is the worst possible ambiguity, so the dispatch is
    strict and the failure surfaces as a 502: the request was fine, the thing
    it depended on was not.
    """
    payload: dict[str, Any] = {"scan_type": body.scan_type, "options": body.options}
    if body.scanners:
        payload["scanners"] = body.scanners

    try:
        findings = await supervisor.dispatch(
            agent_type=body.agent_type,
            payload=payload,
            organization_id=user.organization_id,
            device_id=body.device_id,
            strict=True,
        )
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except AgentUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except AgentTimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc))
    except Exception as exc:
        # Deliberately broad: an agent reads a live host through Windows APIs,
        # WMI, and PowerShell, and the failure modes are open-ended. What
        # matters is that none of them can be mistaken for a clean result.
        logger.error(
            "Scan agent %s failed for organization %s: %s",
            body.agent_type,
            user.organization_id,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=502,
            detail=(
                f"The {body.agent_type} agent failed during this scan, so no "
                f"conclusion can be drawn from it: {exc}"
            ),
        ) from exc

    pipeline = _build_pipeline(db)
    result = await pipeline.process(
        findings=findings,
        organization_id=user.organization_id,
        agent_type=body.agent_type,
        scan_type=body.scan_type,
        device_id=body.device_id,
        initiated_by=user.id,
        min_workflow_severity=body.min_workflow_severity,
    )
    return result.to_dict()


async def _read_capped(file: UploadFile, cap: int) -> Optional[bytes]:
    """
    Read the whole upload, or return None once it exceeds `cap`.

    Read in bounded chunks so an oversized upload is rejected without ever
    holding more than the cap plus one chunk in memory.
    """
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/repository", status_code=status.HTTP_201_CREATED)
async def scan_repository(
    file: UploadFile = File(...),
    scan_type: str = Form("full"),
    user: CurrentUser = Depends(require_permission(Permission.SCAN_RUN)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """
    Scan an uploaded source repository with the DevSecOps (github) agent.

    The archive is untrusted input: it is size-checked, safely extracted into an
    isolated temporary directory, scanned, and deleted. Nothing from it is ever
    executed. Findings flow through the same pipeline as every other scan, so an
    uploaded repo reaches the identical approval / remediation / verification
    workflow — this endpoint adds an intake, not a second path.
    """
    if scan_type not in ("quick", "full"):
        raise HTTPException(status_code=422, detail="scan_type must be 'quick' or 'full'.")

    filename = (file.filename or "").strip()
    if not filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=422, detail="Only .zip repository archives are accepted."
        )

    data = await _read_capped(file, MAX_UPLOAD_BYTES)
    if data is None:
        raise HTTPException(
            status_code=413,
            detail=f"The archive exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
        )
    if not data:
        raise HTTPException(status_code=422, detail="The uploaded file is empty.")

    workdir = Path(tempfile.mkdtemp(prefix="aieso_repo_"))
    try:
        try:
            extraction = safe_extract_zip(data, workdir)
        except ArchiveError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        payload: dict[str, Any] = {
            "scan_type": scan_type,
            "repo_paths": [str(workdir)],
            "options": {},
        }
        try:
            findings = await supervisor.dispatch(
                agent_type="github",
                payload=payload,
                organization_id=user.organization_id,
                strict=True,
            )
        except AgentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except AgentUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except AgentTimeoutError as exc:
            raise HTTPException(status_code=504, detail=str(exc)) from exc
        except Exception as exc:
            logger.error(
                "Repository scan failed for organization %s: %s",
                user.organization_id,
                exc,
                exc_info=True,
            )
            raise HTTPException(
                status_code=502,
                detail=(
                    "The repository scan agent failed, so no conclusion can be "
                    f"drawn from it: {exc}"
                ),
            ) from exc

        pipeline = _build_pipeline(db)
        result = await pipeline.process(
            findings=findings,
            organization_id=user.organization_id,
            agent_type="github",
            scan_type=scan_type,
            initiated_by=user.id,
        )
        out = result.to_dict()
        out["repository"] = {
            "name": safe_repository_name(filename),
            "file_count": extraction.file_count,
            "total_bytes": extraction.total_bytes,
            "scan_type": scan_type,
        }
        return out
    finally:
        # The extracted tree is scratch space, not storage. It is removed on
        # every path — success, agent failure, or a bad archive.
        shutil.rmtree(workdir, ignore_errors=True)


class RepositoryUrlScanRequest(BaseModel):
    """Scan a public repository by URL rather than by uploaded archive."""

    repository_url: str = Field(min_length=1, max_length=400)
    ref: Optional[str] = Field(default=None, max_length=200)
    profile: str = Field(default="full", pattern="^(quick|full)$")


@router.post("/repository/url", status_code=status.HTTP_201_CREATED)
async def scan_repository_url(
    body: RepositoryUrlScanRequest,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_RUN)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """
    Scan a public source repository by URL with the DevSecOps (github) agent.

    The URL is untrusted: it is validated against a strict provider allowlist
    (the SSRF control), cloned into an isolated temporary directory with hooks
    and submodules disabled and nothing executed, scanned, and deleted. Findings
    flow through the same pipeline as every other scan, so a URL scan reaches the
    identical approval / remediation / verification workflow — this is an intake,
    not a second path.
    """
    try:
        target = validate_repository_url(body.repository_url)
        ref = validate_ref(body.ref)
    except RepositoryUrlError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    workdir = Path(tempfile.mkdtemp(prefix="aieso_repo_url_"))
    try:
        try:
            clone = clone_repository(target, ref, workdir)
        except RepositoryUrlError as exc:
            # Validation, clone failure, private repo, timeout, or a limit
            # exceeded — all reported as a controlled 422, never a 500.
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        payload: dict[str, Any] = {
            "scan_type": body.profile,
            "repo_paths": [str(workdir)],
            "options": {},
        }
        try:
            findings = await supervisor.dispatch(
                agent_type="github",
                payload=payload,
                organization_id=user.organization_id,
                strict=True,
            )
        except AgentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except AgentUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except AgentTimeoutError as exc:
            raise HTTPException(status_code=504, detail=str(exc)) from exc
        except Exception as exc:
            logger.error(
                "Repository URL scan failed for organization %s: %s",
                user.organization_id,
                exc,
                exc_info=True,
            )
            raise HTTPException(
                status_code=502,
                detail=(
                    "The repository scan agent failed, so no conclusion can be "
                    f"drawn from it: {exc}"
                ),
            ) from exc

        pipeline = _build_pipeline(db)
        result = await pipeline.process(
            findings=findings,
            organization_id=user.organization_id,
            agent_type="github",
            scan_type=body.profile,
            initiated_by=user.id,
        )
        out = result.to_dict()
        out["repository"] = {
            "name": target.name,
            "owner": target.owner,
            "provider": target.host,
            "ref": ref,
            "file_count": clone.file_count,
            "total_bytes": clone.total_bytes,
            "scan_type": body.profile,
        }
        return out
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


@router.get("")
async def list_scans(
    organization_id: Optional[uuid.UUID] = Query(None),
    limit: int = Query(50, le=200),
    offset: int = Query(0, ge=0),
    user: CurrentUser = Depends(require_permission(Permission.SCAN_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    org_id = resolve_organization_id(user, organization_id)
    rows = await db.execute(
        select(Scan)
        .where(Scan.organization_id == org_id)
        .order_by(Scan.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    scans = rows.scalars().all()
    return {
        "total": len(scans),
        "scans": [
            {
                "id": str(s.id),
                "agent_type": s.agent_type,
                "scan_type": s.scan_type,
                "status": s.status,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "completed_at": s.completed_at.isoformat() if s.completed_at else None,
                "duration_seconds": s.duration_seconds,
                "findings_count": s.findings_count,
                "critical_count": s.critical_count,
                "high_count": s.high_count,
                "medium_count": s.medium_count,
                "low_count": s.low_count,
            }
            for s in scans
        ],
    }
