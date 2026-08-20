from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.api.deps import CurrentUser
from app.management.enrollment import (
    DeviceAuthError,
    EnrollmentError,
    EnrollmentService,
    compute_hardware_fingerprint,
)
from app.management.fleet import OFFLINE_AFTER_SECONDS, FleetError, FleetService
from app.management.operations import (
    STATE_CHANGING_OPERATIONS,
    EndpointOperation,
    OperationError,
    describe_operations,
    get_spec,
    validate_parameters,
)
from app.management.task_queue import EndpointTaskQueue, TaskQueueError
from app.models.device import Device
from app.models.finding import Finding
from app.models.management import DeviceCredential, EndpointEvent, EndpointTask
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest, WorkflowState
from tests.factories import seed_org, seed_user

_HARDWARE = {
    "machine_guid": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    "bios_serial": "BIOS-12345",
    "baseboard_serial": "BOARD-99",
}


def _user(user_record, role: str | None = None) -> CurrentUser:
    return CurrentUser(
        id=user_record.id,
        organization_id=user_record.organization_id,
        email=user_record.email,
        role=role or user_record.role,
    )


@pytest.fixture
async def org_with_manager(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    manager = await seed_user(db_session, org, "manager@acme.test", "soc_manager")
    return org, manager


async def _issue_token(db_session, org, manager, **kwargs):
    service = EnrollmentService(db_session)
    return await service.issue_token(
        organization_id=org.id,
        label=kwargs.pop("label", "Deployment wave 1"),
        created_by=manager.id,
        created_by_email=manager.email,
        **kwargs,
    )


async def _enroll(db_session, token: str, hostname: str = "LAPTOP-001", **kwargs):
    service = EnrollmentService(db_session)
    return await service.enroll(
        token_plaintext=token,
        hostname=hostname,
        agent_version="1.0.0",
        hardware=kwargs.pop("hardware", _HARDWARE),
        **kwargs,
    )


# ======================================================================
# Operation allowlist
# ======================================================================

def test_every_operation_has_a_published_contract():
    published = {entry["operation"] for entry in describe_operations()}
    assert published == {operation.value for operation in EndpointOperation}


def test_an_unknown_operation_is_refused():
    """
    The allowlist is the whole security argument for remote management. An
    unrecognized name must not fall through to anything.
    """
    with pytest.raises(OperationError, match="Unknown endpoint operation"):
        get_spec("run_powershell")


def test_state_changing_operations_are_exactly_the_ones_that_touch_the_endpoint():
    assert STATE_CHANGING_OPERATIONS == {
        EndpointOperation.APPLY_REMEDIATION,
        EndpointOperation.ISOLATE_DEVICE,
        EndpointOperation.RELEASE_ISOLATION,
    }
    for operation in STATE_CHANGING_OPERATIONS:
        assert get_spec(operation).changes_state is True


def test_release_isolation_is_reachable_on_an_isolated_device():
    """Otherwise isolation is a one-way door needing a desk visit to undo."""
    assert get_spec(EndpointOperation.RELEASE_ISOLATION).allowed_while_isolated is True
    assert get_spec(EndpointOperation.DEEP_SCAN).allowed_while_isolated is False


def test_an_unknown_parameter_is_rejected_rather_than_dropped():
    """
    Silently ignoring one means a manager who types `scanner` for `scanners`
    gets a scan that quietly did something else, with no error to explain it.
    """
    with pytest.raises(OperationError, match="does not accept"):
        validate_parameters(EndpointOperation.QUICK_SCAN, {"scanner": ["defender"]})


def test_a_required_parameter_must_be_supplied():
    with pytest.raises(OperationError, match="requires the 'reason'"):
        validate_parameters(EndpointOperation.ISOLATE_DEVICE, {})


def test_parameter_types_and_choices_are_enforced():
    with pytest.raises(OperationError, match="expects str"):
        validate_parameters(EndpointOperation.SECURITY_SCAN, {"scan_type": 5})
    with pytest.raises(OperationError, match="must be one of"):
        validate_parameters(EndpointOperation.SECURITY_SCAN, {"scan_type": "exhaustive"})


def test_a_bool_does_not_satisfy_an_int_parameter():
    """bool subclasses int, so True would otherwise pass a numeric check."""
    with pytest.raises(OperationError, match="got bool"):
        validate_parameters(
            EndpointOperation.GENERATE_REPORT, {"report_type": True}
        )


def test_defaults_are_applied_for_omitted_optional_parameters():
    assert validate_parameters(EndpointOperation.SECURITY_SCAN, {}) == {
        "scan_type": "quick"
    }


def test_list_parameters_are_bounded_in_length_and_content():
    with pytest.raises(OperationError, match="at most 200"):
        validate_parameters(
            EndpointOperation.THREAT_HUNT, {"ioc_hashes": ["a"] * 201}
        )
    with pytest.raises(OperationError, match="short strings or numbers"):
        validate_parameters(
            EndpointOperation.THREAT_HUNT, {"ioc_hashes": [{"nested": "object"}]}
        )


# ======================================================================
# Enrollment
# ======================================================================

async def test_a_token_is_returned_once_and_only_its_digest_is_stored(
    db_session, org_with_manager
):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)

    from app.models.management import EnrollmentToken

    stored = (
        await db_session.execute(select(EnrollmentToken))
    ).scalar_one()
    assert issued.token.startswith("aieso_enr_")
    assert issued.token not in stored.token_hash
    assert stored.token_prefix in issued.token


async def test_enrollment_creates_a_device_and_a_scoped_credential(
    db_session, org_with_manager
):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)

    enrolled = await _enroll(db_session, issued.token)

    assert enrolled.organization_id == org.id
    assert enrolled.credential.startswith("aieso_dev_")
    assert enrolled.is_reenrollment is False

    device = (
        await db_session.execute(select(Device).where(Device.id == enrolled.device_id))
    ).scalar_one()
    assert device.hostname == "LAPTOP-001"
    assert device.agent_status == "online"


async def test_a_single_use_token_cannot_be_used_twice(db_session, org_with_manager):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager, max_uses=1)

    await _enroll(db_session, issued.token, hostname="LAPTOP-001")

    with pytest.raises(EnrollmentError, match="not valid"):
        await _enroll(
            db_session,
            issued.token,
            hostname="LAPTOP-002",
            hardware={"machine_guid": "different"},
        )


async def test_an_expired_token_is_refused(db_session, org_with_manager):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)

    from app.models.management import EnrollmentToken

    token = (
        await db_session.execute(
            select(EnrollmentToken).where(EnrollmentToken.id == issued.token_id)
        )
    ).scalar_one()
    token.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    await db_session.flush()

    with pytest.raises(EnrollmentError, match="not valid"):
        await _enroll(db_session, issued.token)


async def test_a_revoked_token_is_refused(db_session, org_with_manager):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)

    await EnrollmentService(db_session).revoke_token(
        organization_id=org.id,
        token_id=issued.token_id,
        revoked_by=manager.id,
        revoked_by_email=manager.email,
    )

    with pytest.raises(EnrollmentError, match="not valid"):
        await _enroll(db_session, issued.token)


@pytest.mark.parametrize("bad", ["", "not-a-token", "aieso_enr_wrongvalue"])
async def test_every_token_rejection_returns_the_same_message(
    db_session, org_with_manager, bad
):
    """
    Enrollment is reachable by anything that can connect. Distinguishing
    'expired' from 'unknown' would confirm which guessed tokens once existed.
    """
    with pytest.raises(EnrollmentError) as exc_info:
        await _enroll(db_session, bad)
    assert exc_info.value.message == "That enrollment token is not valid."
    assert exc_info.value.code == "INVALID_ENROLLMENT_TOKEN"


async def test_re_enrolling_the_same_hardware_updates_rather_than_duplicates(
    db_session, org_with_manager
):
    """
    Otherwise a reimaged laptop becomes a duplicate: the fleet count drifts,
    the old record alerts forever, and a licence seat is consumed by a ghost.
    """
    org, manager = org_with_manager
    first = await _issue_token(db_session, org, manager)
    second = await _issue_token(db_session, org, manager, label="wave 2")

    original = await _enroll(db_session, first.token, hostname="LAPTOP-001")
    again = await _enroll(db_session, second.token, hostname="LAPTOP-RENAMED")

    assert again.device_id == original.device_id
    assert again.is_reenrollment is True

    devices = (
        await db_session.execute(select(Device).where(Device.organization_id == org.id))
    ).scalars().all()
    assert len(devices) == 1
    assert devices[0].hostname == "LAPTOP-RENAMED"


async def test_re_enrollment_revokes_the_previous_credential(
    db_session, org_with_manager
):
    """A stolen credential must not keep working after the agent is reinstalled."""
    org, manager = org_with_manager
    first = await _issue_token(db_session, org, manager)
    second = await _issue_token(db_session, org, manager, label="wave 2")

    original = await _enroll(db_session, first.token)
    await _enroll(db_session, second.token)

    service = EnrollmentService(db_session)
    with pytest.raises(DeviceAuthError):
        await service.authenticate(original.credential)


async def test_the_same_hostname_on_different_hardware_is_a_new_device(
    db_session, org_with_manager
):
    org, manager = org_with_manager
    first = await _issue_token(db_session, org, manager, max_uses=5)

    await _enroll(db_session, first.token, hostname="LAPTOP-001", hardware=_HARDWARE)
    await _enroll(
        db_session,
        first.token,
        hostname="LAPTOP-001",
        hardware={"machine_guid": "a-completely-different-machine"},
    )

    devices = (
        await db_session.execute(select(Device).where(Device.organization_id == org.id))
    ).scalars().all()
    assert len(devices) == 2


async def test_enrollment_stops_at_the_licensed_device_ceiling(
    db_session, org_with_manager
):
    org, manager = org_with_manager
    org.max_devices = 1
    await db_session.flush()

    issued = await _issue_token(db_session, org, manager, max_uses=5)
    await _enroll(db_session, issued.token, hostname="LAPTOP-001")

    with pytest.raises(EnrollmentError, match="licensed limit"):
        await _enroll(
            db_session,
            issued.token,
            hostname="LAPTOP-002",
            hardware={"machine_guid": "second-machine"},
        )


def test_a_fingerprint_needs_at_least_one_meaningful_attribute():
    assert compute_hardware_fingerprint({}) is None
    assert compute_hardware_fingerprint({"machine_guid": "", "cpu_id": ""}) is None
    assert compute_hardware_fingerprint({"cpu_id": "x"}) is not None


def test_fingerprints_are_stable_and_distinguishing():
    assert compute_hardware_fingerprint(_HARDWARE) == compute_hardware_fingerprint(
        dict(_HARDWARE)
    )
    assert compute_hardware_fingerprint(_HARDWARE) != compute_hardware_fingerprint(
        {**_HARDWARE, "machine_guid": "other"}
    )


# ======================================================================
# Device authentication
# ======================================================================

async def test_a_device_authenticates_as_itself_and_nothing_more(
    db_session, org_with_manager
):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)
    enrolled = await _enroll(db_session, issued.token)

    identity = await EnrollmentService(db_session).authenticate(enrolled.credential)

    assert identity.device_id == enrolled.device_id
    assert identity.organization_id == org.id
    # No role, no permissions: there is nothing on this object to widen.
    assert not hasattr(identity, "role")
    assert not hasattr(identity, "permissions")


@pytest.mark.parametrize(
    "credential", ["", "garbage", "aieso_dev_nonexistentvalue", "Bearer something"]
)
async def test_bad_device_credentials_are_refused_identically(db_session, credential):
    with pytest.raises(DeviceAuthError):
        await EnrollmentService(db_session).authenticate(credential)


async def test_a_revoked_device_cannot_authenticate(db_session, org_with_manager):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)
    enrolled = await _enroll(db_session, issued.token)

    service = EnrollmentService(db_session)
    await service.revoke_device(
        organization_id=org.id,
        device_id=enrolled.device_id,
        revoked_by=manager.id,
        revoked_by_email=manager.email,
        reason="lost laptop",
    )

    with pytest.raises(DeviceAuthError):
        await service.authenticate(enrolled.credential)


async def test_revoking_a_device_keeps_its_record(db_session, org_with_manager):
    """The evidence of what happened on that machine is usually why it was revoked."""
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)
    enrolled = await _enroll(db_session, issued.token)

    await EnrollmentService(db_session).revoke_device(
        organization_id=org.id,
        device_id=enrolled.device_id,
        revoked_by=manager.id,
        revoked_by_email=manager.email,
        reason="decommissioned",
    )

    device = (
        await db_session.execute(select(Device).where(Device.id == enrolled.device_id))
    ).scalar_one_or_none()
    assert device is not None
    assert device.agent_status == "offline"


async def test_rotation_issues_a_new_credential_and_retires_the_old(
    db_session, org_with_manager
):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)
    enrolled = await _enroll(db_session, issued.token)

    service = EnrollmentService(db_session)
    identity = await service.authenticate(enrolled.credential)
    rotated, _ = await service.rotate_credential(identity, _HARDWARE)

    assert rotated != enrolled.credential
    assert (await service.authenticate(rotated)).device_id == enrolled.device_id
    with pytest.raises(DeviceAuthError):
        await service.authenticate(enrolled.credential)


async def test_rotation_from_different_hardware_is_refused(
    db_session, org_with_manager
):
    """
    Checked at rotation rather than every request: constant verification would
    lock out a legitimate endpoint after a disk swap, while this still makes a
    cloned credential detectable, because the clone must eventually rotate.
    """
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)
    enrolled = await _enroll(db_session, issued.token)

    service = EnrollmentService(db_session)
    identity = await service.authenticate(enrolled.credential)

    with pytest.raises(DeviceAuthError):
        await service.rotate_credential(identity, {"machine_guid": "attacker-machine"})


async def test_a_credential_never_crosses_organizations(db_session, org_with_manager):
    org, manager = org_with_manager
    other = await seed_org(db_session, "Globex", "globex")

    issued = await _issue_token(db_session, org, manager)
    enrolled = await _enroll(db_session, issued.token)

    identity = await EnrollmentService(db_session).authenticate(enrolled.credential)
    assert identity.organization_id == org.id
    assert identity.organization_id != other.id


async def test_stored_credentials_are_digests(db_session, org_with_manager):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager)
    enrolled = await _enroll(db_session, issued.token)

    stored = (await db_session.execute(select(DeviceCredential))).scalar_one()
    assert enrolled.credential not in stored.secret_hash
    assert len(stored.secret_hash) == 64


# ======================================================================
# Task queue
# ======================================================================

@pytest.fixture
async def enrolled_fleet(db_session, org_with_manager):
    org, manager = org_with_manager
    issued = await _issue_token(db_session, org, manager, max_uses=10)
    first = await _enroll(db_session, issued.token, hostname="LAPTOP-001")
    second = await _enroll(
        db_session,
        issued.token,
        hostname="LAPTOP-002",
        hardware={"machine_guid": "second-machine"},
    )
    return org, manager, first, second


async def test_a_read_only_operation_queues_without_an_approval(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)

    result = await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )

    assert result.queued == 1
    assert len(result.task_ids) == 1


async def test_dispatch_reaches_every_device_in_a_group(db_session, enrolled_fleet):
    org, manager, first, second = enrolled_fleet
    fleet = FleetService(db_session)
    group = await fleet.create_group(org.id, "Finance", manager.id)
    await fleet.set_group_membership(
        org.id, group.id, [first.device_id, second.device_id], manager.id
    )

    result = await EndpointTaskQueue(db_session).dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        group_id=group.id,
    )
    assert result.queued == 2


async def test_a_state_changing_operation_cannot_be_queued_without_an_approval(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet

    with pytest.raises(TaskQueueError, match="requires an approved request"):
        await EndpointTaskQueue(db_session).dispatch(
            user=_user(manager),
            operation="isolate_device",
            organization_id=org.id,
            device_ids=[first.device_id],
            parameters={"reason": "ransomware detected"},
        )


async def _approved_request(db_session, org, status: str = "approved") -> ApprovalRequest:
    # A finding is always the product of a scan — the column is NOT NULL — so
    # the fixture builds the chain rather than a detached row.
    scan = Scan(
        organization_id=org.id,
        agent_type="security",
        scan_type="quick",
        status="completed",
    )
    db_session.add(scan)
    await db_session.flush()

    finding = Finding(
        scan_id=scan.id,
        organization_id=org.id,
        finding_type="malware",
        severity="critical",
        title="Ransomware behaviour detected",
        description="Mass file rename observed.",
    )
    db_session.add(finding)
    await db_session.flush()

    workflow = WorkflowState(
        finding_id=finding.id,
        organization_id=org.id,
        current_stage="user_approval",
    )
    db_session.add(workflow)
    await db_session.flush()

    approval = ApprovalRequest(
        workflow_state_id=workflow.id,
        organization_id=org.id,
        finding_id=finding.id,
        title="Isolate LAPTOP-001",
        description="Contain the endpoint.",
        action_summary="Isolate device from the network.",
        risk_level="critical",
        status=status,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=4),
    )
    db_session.add(approval)
    await db_session.flush()
    return approval


async def test_a_granted_approval_permits_a_state_changing_dispatch(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    approval = await _approved_request(db_session, org)

    result = await EndpointTaskQueue(db_session).dispatch(
        user=_user(manager),
        operation="isolate_device",
        organization_id=org.id,
        device_ids=[first.device_id],
        parameters={"reason": "ransomware detected"},
        approval_request_id=approval.id,
    )
    assert result.queued == 1


async def test_a_pending_approval_does_not_permit_dispatch(db_session, enrolled_fleet):
    org, manager, first, _ = enrolled_fleet
    approval = await _approved_request(db_session, org, status="pending")

    with pytest.raises(TaskQueueError, match="not granted"):
        await EndpointTaskQueue(db_session).dispatch(
            user=_user(manager),
            operation="isolate_device",
            organization_id=org.id,
            device_ids=[first.device_id],
            parameters={"reason": "test"},
            approval_request_id=approval.id,
        )


async def test_an_approval_revoked_after_queuing_cancels_the_task_at_claim_time(
    db_session, enrolled_fleet
):
    """
    An approval can be withdrawn or expire between queuing and collection. The
    endpoint must not act on a decision that is no longer in force.
    """
    org, manager, first, _ = enrolled_fleet
    approval = await _approved_request(db_session, org)
    queue = EndpointTaskQueue(db_session)

    await queue.dispatch(
        user=_user(manager),
        operation="isolate_device",
        organization_id=org.id,
        device_ids=[first.device_id],
        parameters={"reason": "ransomware"},
        approval_request_id=approval.id,
    )

    approval.status = "cancelled"
    await db_session.flush()

    claimed = await queue.claim(first.device_id, org.id)
    assert claimed == []

    task = (await db_session.execute(select(EndpointTask))).scalar_one()
    assert task.status == "cancelled"
    assert "no longer valid" in task.error


async def test_an_expired_approval_is_refused_at_claim_time(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    approval = await _approved_request(db_session, org)
    queue = EndpointTaskQueue(db_session)

    await queue.dispatch(
        user=_user(manager),
        operation="isolate_device",
        organization_id=org.id,
        device_ids=[first.device_id],
        parameters={"reason": "ransomware"},
        approval_request_id=approval.id,
    )

    approval.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.flush()

    assert await queue.claim(first.device_id, org.id) == []


async def test_an_analyst_may_queue_a_quick_scan_but_not_a_deep_one(
    db_session, enrolled_fleet
):
    """
    Permission and rank answer different questions: 'may this role do this kind
    of thing' and 'is this role senior enough for this particular operation'.
    """
    org, manager, first, _ = enrolled_fleet
    analyst = await seed_user(db_session, org, "analyst@acme.test", "analyst")
    queue = EndpointTaskQueue(db_session)

    result = await queue.dispatch(
        user=_user(analyst),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )
    assert result.queued == 1

    with pytest.raises(TaskQueueError, match="soc_manager"):
        await queue.dispatch(
            user=_user(analyst),
            operation="deep_scan",
            organization_id=org.id,
            device_ids=[first.device_id],
        )


async def test_a_readonly_role_cannot_queue_a_scan(db_session, enrolled_fleet):
    org, manager, first, _ = enrolled_fleet
    viewer = await seed_user(db_session, org, "viewer@acme.test", "readonly")

    with pytest.raises(TaskQueueError, match="does not grant"):
        await EndpointTaskQueue(db_session).dispatch(
            user=_user(viewer),
            operation="quick_scan",
            organization_id=org.id,
            device_ids=[first.device_id],
        )


async def test_an_isolated_device_is_skipped_with_a_reason_not_a_failure(
    db_session, enrolled_fleet
):
    """
    A fleet-wide scan should scan the rest and say what it left out; failing
    everything for one exception makes bulk operations unusable.
    """
    org, manager, first, second = enrolled_fleet
    device = (
        await db_session.execute(select(Device).where(Device.id == first.device_id))
    ).scalar_one()
    device.is_isolated = True
    await db_session.flush()

    result = await EndpointTaskQueue(db_session).dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id, second.device_id],
    )

    assert result.queued == 1
    assert result.skipped == 1
    assert "isolated" in result.skipped_reasons[str(first.device_id)]


async def test_a_management_operation_still_reaches_an_isolated_device(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    device = (
        await db_session.execute(select(Device).where(Device.id == first.device_id))
    ).scalar_one()
    device.is_isolated = True
    await db_session.flush()

    result = await EndpointTaskQueue(db_session).dispatch(
        user=_user(manager),
        operation="health_check",
        organization_id=org.id,
        device_ids=[first.device_id],
    )
    assert result.queued == 1


async def test_dispatch_cannot_reach_another_organizations_devices(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    other_org = await seed_org(db_session, "Globex", "globex")
    other_manager = await seed_user(db_session, other_org, "m@globex.test", "soc_manager")

    with pytest.raises(TaskQueueError, match="No devices matched"):
        await EndpointTaskQueue(db_session).dispatch(
            user=_user(other_manager),
            operation="quick_scan",
            organization_id=other_org.id,
            device_ids=[first.device_id],
        )


async def test_a_device_only_ever_claims_its_own_tasks(db_session, enrolled_fleet):
    org, manager, first, second = enrolled_fleet
    queue = EndpointTaskQueue(db_session)

    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )

    assert len(await queue.claim(first.device_id, org.id)) == 1
    assert await queue.claim(second.device_id, org.id) == []


async def test_a_claimed_task_is_not_handed_out_again(db_session, enrolled_fleet):
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )

    assert len(await queue.claim(first.device_id, org.id)) == 1
    assert await queue.claim(first.device_id, org.id) == []


async def test_the_full_task_lifecycle(db_session, enrolled_fleet):
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )

    claimed = (await queue.claim(first.device_id, org.id))[0]
    accepted = await queue.acknowledge(
        first.device_id, claimed.task_id, claimed.claim_token
    )
    assert accepted.status == "running"

    reported = await queue.report(
        device_id=first.device_id,
        task_id=claimed.task_id,
        claim_token=claimed.claim_token,
        status="completed",
        result={"findings": 3},
    )
    assert reported.status == "completed"
    assert reported.result == {"findings": 3}


async def test_a_duplicate_report_is_accepted_and_ignored(db_session, enrolled_fleet):
    """
    The endpoint may have finished and lost the response. Erroring would push
    it to retry work it already did — for a remediation, doing it twice.
    """
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )
    claimed = (await queue.claim(first.device_id, org.id))[0]

    await queue.report(
        first.device_id, claimed.task_id, claimed.claim_token, "completed"
    )
    again = await queue.report(
        first.device_id, claimed.task_id, claimed.claim_token, "failed", error="late"
    )

    assert again.status == "completed"
    assert again.error is None


async def test_a_report_with_the_wrong_claim_token_is_refused(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )
    claimed = (await queue.claim(first.device_id, org.id))[0]

    with pytest.raises(TaskQueueError, match="not claimed with that token"):
        await queue.report(
            first.device_id, claimed.task_id, "forged-token", "completed"
        )


async def test_a_device_cannot_report_another_devices_task(
    db_session, enrolled_fleet
):
    org, manager, first, second = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )
    claimed = (await queue.claim(first.device_id, org.id))[0]

    with pytest.raises(TaskQueueError, match="not found"):
        await queue.report(
            second.device_id, claimed.task_id, claimed.claim_token, "completed"
        )


async def test_an_uncollected_task_expires(db_session, enrolled_fleet):
    """A laptop back from three weeks of leave must not be ambushed by old work."""
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )

    task = (await db_session.execute(select(EndpointTask))).scalar_one()
    task.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.flush()

    assert await queue.claim(first.device_id, org.id) == []
    await db_session.refresh(task)
    assert task.status == "expired"


async def test_cancelling_a_running_task_does_not_interrupt_the_endpoint(
    db_session, enrolled_fleet
):
    """Stopping a remediation halfway is worse than letting it finish and verify."""
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )
    claimed = (await queue.claim(first.device_id, org.id))[0]
    await queue.acknowledge(first.device_id, claimed.task_id, claimed.claim_token)

    cancelled = await queue.cancel(_user(manager), org.id, claimed.task_id)
    assert cancelled.status == "cancelled"


async def test_a_finished_task_cannot_be_cancelled(db_session, enrolled_fleet):
    org, manager, first, _ = enrolled_fleet
    queue = EndpointTaskQueue(db_session)
    await queue.dispatch(
        user=_user(manager),
        operation="quick_scan",
        organization_id=org.id,
        device_ids=[first.device_id],
    )
    claimed = (await queue.claim(first.device_id, org.id))[0]
    await queue.report(
        first.device_id, claimed.task_id, claimed.claim_token, "completed"
    )

    with pytest.raises(TaskQueueError, match="already finished"):
        await queue.cancel(_user(manager), org.id, claimed.task_id)


# ======================================================================
# Fleet
# ======================================================================

async def test_a_heartbeat_updates_live_state_and_appends_to_history(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)
    fleet = FleetService(db_session)

    await fleet.record_heartbeat(
        identity,
        {"agent_status": "online", "cpu_percent": 42.5, "security_score": 88.0},
    )

    device = (
        await db_session.execute(select(Device).where(Device.id == first.device_id))
    ).scalar_one()
    assert device.last_seen_at is not None
    assert device.risk_score == pytest.approx(12.0)

    history = await fleet.heartbeat_history(org.id, first.device_id)
    assert len(history) == 1
    assert history[0]["cpu_percent"] == 42.5


async def test_out_of_range_heartbeat_values_are_clamped_not_rejected(
    db_session, enrolled_fleet
):
    """
    Values arrive from software on a machine that may itself be compromised.
    A nonsensical figure is not a reason to drop the beat, but it is a reason
    not to store it verbatim.
    """
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)

    record = await FleetService(db_session).record_heartbeat(
        identity, {"cpu_percent": -50, "memory_percent": 9_999}
    )
    assert record.cpu_percent == 0.0
    assert record.memory_percent == 100.0


async def test_a_future_dated_heartbeat_is_clamped_to_now(db_session, enrolled_fleet):
    """Trusting it would make the device look permanently fresh and hide an outage."""
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()

    record = await FleetService(db_session).record_heartbeat(
        identity, {"reported_at": future}
    )
    assert record.reported_at <= datetime.now(timezone.utc) + timedelta(seconds=5)


async def test_a_backfilled_heartbeat_does_not_overwrite_current_state(
    db_session, enrolled_fleet
):
    """Otherwise a reconnecting endpoint flips back to whatever it last reported."""
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)
    fleet = FleetService(db_session)

    await fleet.record_heartbeat(identity, {"security_score": 90.0})
    device = (
        await db_session.execute(select(Device).where(Device.id == first.device_id))
    ).scalar_one()
    live_seen = device.last_seen_at

    await fleet.record_heartbeat(
        identity, {"security_score": 10.0}, is_backfilled=True
    )
    await db_session.refresh(device)

    assert device.last_seen_at == live_seen
    assert device.risk_score == pytest.approx(10.0)


async def test_silent_devices_are_marked_offline(db_session, enrolled_fleet):
    """A machine that is switched off cannot report that it is."""
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)
    fleet = FleetService(db_session)
    await fleet.record_heartbeat(identity, {})

    device = (
        await db_session.execute(select(Device).where(Device.id == first.device_id))
    ).scalar_one()
    device.last_seen_at = datetime.now(timezone.utc) - timedelta(
        seconds=OFFLINE_AFTER_SECONDS + 60
    )
    await db_session.flush()

    assert await fleet.mark_stale_devices_offline(org.id) == 1
    await db_session.refresh(device)
    assert device.agent_status == "offline"


async def test_repeated_events_are_merged_rather_than_multiplied(
    db_session, enrolled_fleet
):
    """
    A beaconing implant emits the same event every thirty seconds; a thousand
    identical rows describe it worse and bury everything else.
    """
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)
    fleet = FleetService(db_session)

    event = {
        "event_type": "network.beacon",
        "title": "Periodic outbound connection to 203.0.113.9",
        "severity": "high",
        "dedupe_key": "beacon:203.0.113.9:443",
    }

    first_pass = await fleet.ingest_events(identity, [event])
    second_pass = await fleet.ingest_events(identity, [event, event])

    assert first_pass["created"] == 1
    assert second_pass["merged"] == 2

    stored = (await db_session.execute(select(EndpointEvent))).scalar_one()
    assert stored.occurrence_count == 3


async def test_a_worse_recurrence_raises_severity_but_not_the_reverse(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)
    fleet = FleetService(db_session)
    base = {"event_type": "proc.suspicious", "title": "Odd process", "dedupe_key": "k"}

    await fleet.ingest_events(identity, [{**base, "severity": "medium"}])
    await fleet.ingest_events(identity, [{**base, "severity": "critical"}])
    await fleet.ingest_events(identity, [{**base, "severity": "low"}])

    stored = (await db_session.execute(select(EndpointEvent))).scalar_one()
    assert stored.severity == "critical"


async def test_an_oversized_event_batch_is_refused(db_session, enrolled_fleet):
    org, manager, first, _ = enrolled_fleet
    identity = await EnrollmentService(db_session).authenticate(first.credential)

    with pytest.raises(FleetError, match="At most"):
        await FleetService(db_session).ingest_events(
            identity,
            [{"event_type": "x", "title": "y"} for _ in range(101)],
        )


async def test_the_fleet_summary_counts_only_this_organization(
    db_session, enrolled_fleet
):
    org, manager, first, second = enrolled_fleet
    other = await seed_org(db_session, "Globex", "globex")
    other_manager = await seed_user(db_session, other, "m@globex.test", "soc_manager")
    other_token = await _issue_token(db_session, other, other_manager)
    await _enroll(
        db_session,
        other_token.token,
        hostname="GLOBEX-01",
        hardware={"machine_guid": "globex-machine"},
    )

    summary = await FleetService(db_session).summary(org.id)
    assert summary.total_devices == 2


async def test_device_detail_is_not_readable_across_organizations(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    other = await seed_org(db_session, "Globex", "globex")

    with pytest.raises(FleetError, match="not found"):
        await FleetService(db_session).device_detail(other.id, first.device_id)


async def test_group_membership_is_declarative(db_session, enrolled_fleet):
    """A manager editing a group is describing the end state, not a delta."""
    org, manager, first, second = enrolled_fleet
    fleet = FleetService(db_session)
    group = await fleet.create_group(org.id, "Finance", manager.id)

    await fleet.set_group_membership(
        org.id, group.id, [first.device_id, second.device_id], manager.id
    )
    result = await fleet.set_group_membership(
        org.id, group.id, [second.device_id], manager.id
    )

    assert result["members"] == 1
    groups = await fleet.list_groups(org.id)
    assert groups[0]["device_count"] == 1


async def test_group_membership_ignores_devices_from_another_organization(
    db_session, enrolled_fleet
):
    org, manager, first, _ = enrolled_fleet
    fleet = FleetService(db_session)
    group = await fleet.create_group(org.id, "Finance", manager.id)

    result = await fleet.set_group_membership(
        org.id, group.id, [first.device_id, uuid.uuid4()], manager.id
    )
    assert result["members"] == 1
    assert result["rejected"] == 1


async def test_duplicate_group_names_are_refused(db_session, enrolled_fleet):
    org, manager, _, _ = enrolled_fleet
    fleet = FleetService(db_session)
    await fleet.create_group(org.id, "Finance", manager.id)

    with pytest.raises(FleetError, match="already exists"):
        await fleet.create_group(org.id, "finance", manager.id)
