from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.agents.security.remediation import (
    IsolateDeviceAction,
    KillProcessAction,
    QuarantineFileAction,
    RemediationExecutor,
    RemediationNotApprovedError,
)
from app.core.workflow_engine import WorkflowStage
from app.models.workflow import WorkflowState


def _workflow(
    stage: str = WorkflowStage.EXECUTE.value,
    approved: bool = True,
    auto_remediate: bool = False,
    approval_expired: bool = False,
) -> WorkflowState:
    now = datetime.now(timezone.utc)
    return WorkflowState(
        id=uuid.uuid4(),
        finding_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        current_stage=stage,
        auto_remediate=auto_remediate,
        approved_at=now - timedelta(minutes=5) if approved else None,
        approval_expires_at=(now - timedelta(hours=1)) if approval_expired else (now + timedelta(hours=1)),
    )


# ----------------------------------------------------------------------
# The approval gate — the security-critical invariant of this module
# ----------------------------------------------------------------------

def test_approved_workflow_in_execute_stage_passes():
    RemediationExecutor.assert_approved(_workflow())


def test_unapproved_workflow_is_refused():
    with pytest.raises(RemediationNotApprovedError, match="no human approval"):
        RemediationExecutor.assert_approved(_workflow(approved=False))


def test_wrong_stage_is_refused():
    with pytest.raises(RemediationNotApprovedError, match="not 'execute'"):
        RemediationExecutor.assert_approved(
            _workflow(stage=WorkflowStage.USER_APPROVAL.value)
        )


def test_expired_approval_is_refused():
    with pytest.raises(RemediationNotApprovedError, match="expired"):
        RemediationExecutor.assert_approved(_workflow(approval_expired=True))


def test_auto_remediate_bypasses_human_approval():
    RemediationExecutor.assert_approved(_workflow(approved=False, auto_remediate=True))


def test_auto_remediate_still_requires_execute_stage():
    with pytest.raises(RemediationNotApprovedError, match="not 'execute'"):
        RemediationExecutor.assert_approved(
            _workflow(stage=WorkflowStage.RECOMMEND.value, auto_remediate=True)
        )


@pytest.mark.asyncio
async def test_executor_refuses_to_run_action_without_approval(tmp_path):
    """The gate must block before the action's execute() is ever reached."""
    target = tmp_path / "evidence.bin"
    target.write_bytes(b"do not touch")

    executor = RemediationExecutor()
    action = QuarantineFileAction(str(target), quarantine_dir=str(tmp_path / "q"))

    with pytest.raises(RemediationNotApprovedError):
        await executor.execute(action, _workflow(approved=False))

    # The file must be untouched — proof the action never ran.
    assert target.exists()
    assert target.read_bytes() == b"do not touch"


# ----------------------------------------------------------------------
# Quarantine round trip
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_quarantine_moves_file_and_rollback_restores_it(tmp_path):
    target = tmp_path / "malware.exe"
    target.write_bytes(b"malicious payload")
    quarantine_dir = tmp_path / "quarantine"

    executor = RemediationExecutor()
    action = QuarantineFileAction(str(target), quarantine_dir=str(quarantine_dir))
    workflow = _workflow()

    result = await executor.execute(action, workflow)

    assert result.succeeded, result.error
    assert not target.exists(), "file should have been moved out of its original location"
    assert result.rollback_token is not None

    restored = await executor.rollback(action, workflow, result.rollback_token)

    assert restored.succeeded, restored.error
    assert target.exists()
    assert target.read_bytes() == b"malicious payload"


@pytest.mark.asyncio
async def test_quarantine_missing_file_fails_cleanly(tmp_path):
    executor = RemediationExecutor()
    action = QuarantineFileAction(str(tmp_path / "nope.exe"), quarantine_dir=str(tmp_path / "q"))

    result = await executor.execute(action, _workflow())

    assert not result.succeeded
    assert result.error == "FILE_NOT_FOUND"


@pytest.mark.asyncio
async def test_quarantine_writes_restorable_metadata(tmp_path):
    import json

    target = tmp_path / "sample.exe"
    target.write_bytes(b"x" * 128)
    quarantine_dir = tmp_path / "q"

    action = QuarantineFileAction(str(target), quarantine_dir=str(quarantine_dir))
    result = await RemediationExecutor().execute(action, _workflow())

    metadata_path = result.rollback_token["metadata_path"]
    with open(metadata_path, encoding="utf-8") as handle:
        metadata = json.load(handle)

    assert metadata["original_path"] == str(target)
    assert metadata["size_bytes"] == 128


@pytest.mark.asyncio
async def test_rollback_with_invalid_token_fails_cleanly(tmp_path):
    action = QuarantineFileAction(str(tmp_path / "f.exe"), quarantine_dir=str(tmp_path / "q"))
    result = await RemediationExecutor().rollback(action, _workflow(), {"bogus": True})

    assert not result.succeeded
    assert result.error == "INVALID_ROLLBACK_TOKEN"


# ----------------------------------------------------------------------
# Process termination safety
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_kill_refuses_when_pid_was_recycled():
    """
    The running test process exists, but under a different name than claimed,
    which is exactly the PID-reuse case the identity check exists to catch.
    """
    action = KillProcessAction(pid=os.getpid(), expected_name="definitely-not-this.exe")
    result = await RemediationExecutor().execute(action, _workflow())

    assert not result.succeeded
    assert result.error == "PID_IDENTITY_MISMATCH"


@pytest.mark.asyncio
async def test_kill_nonexistent_pid_is_treated_as_success():
    # PID 0 is never a normal user process target.
    action = KillProcessAction(pid=999_999_999, expected_name="ghost.exe")
    result = await RemediationExecutor().execute(action, _workflow())

    assert result.succeeded
    assert "already exited" in result.summary


@pytest.mark.asyncio
async def test_kill_process_cannot_be_rolled_back():
    action = KillProcessAction(pid=1, expected_name="x.exe")
    result = await action.rollback({"pid": 1})

    assert not result.succeeded
    assert result.error == "ACTION_NOT_REVERSIBLE"
    assert action.is_reversible is False


# ----------------------------------------------------------------------
# Isolation input validation
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_address",
    [
        "10.0.0.1; shutdown /s",
        "$(whoami)",
        "evil.example.com",
        "10.0.0.1 && net user",
        "",
    ],
)
def test_isolation_rejects_non_ip_management_address(bad_address):
    """Command construction must be unreachable for anything that is not a literal IP."""
    with pytest.raises(ValueError):
        IsolateDeviceAction(bad_address)


@pytest.mark.parametrize("address", ["10.0.0.5", "192.168.1.100", "2001:db8::1"])
def test_isolation_accepts_valid_ip(address):
    action = IsolateDeviceAction(address)
    assert action.management_ip
    assert address.split("/")[0] in action.preview()


def test_isolation_preview_states_user_impact():
    preview = IsolateDeviceAction("10.0.0.5").preview()
    assert "loses all network access" in preview
    assert "10.0.0.5" in preview


# ----------------------------------------------------------------------
# Preview contract
# ----------------------------------------------------------------------

def test_every_action_preview_is_non_empty(tmp_path):
    actions = [
        KillProcessAction(1234, "evil.exe"),
        QuarantineFileAction(str(tmp_path / "a.exe")),
        IsolateDeviceAction("10.0.0.5"),
    ]
    for action in actions:
        preview = action.preview()
        assert len(preview) > 40, f"{action.action_type} preview is too thin to approve against"
