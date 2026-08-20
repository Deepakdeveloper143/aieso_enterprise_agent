from __future__ import annotations

import uuid

import pytest

from app.core.permissions import Role
from app.services.user_admin import (
    LastAdministratorError,
    PrivilegeEscalationError,
    UserAdminError,
    WeakPasswordError,
    assert_can_assign_role,
    assert_can_manage_user,
    assert_not_last_administrator,
    assert_not_self,
    assert_role_is_known,
    generate_temporary_password,
    validate_password_strength,
)
from tests.factories import seed_org, seed_user


# ----------------------------------------------------------------------
# Role assignment boundaries
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "actor,target",
    [
        (Role.ADMIN, Role.SUPER_ADMIN),
        (Role.SOC_MANAGER, Role.ADMIN),
        (Role.ANALYST, Role.SOC_MANAGER),
        (Role.READONLY, Role.ANALYST),
    ],
)
def test_cannot_assign_a_role_above_your_own(actor, target):
    """Otherwise an admin could mint a super_admin and sign in as it."""
    with pytest.raises(PrivilegeEscalationError, match="outranks your own"):
        assert_can_assign_role(actor.value, target.value)


@pytest.mark.parametrize(
    "actor,target",
    [
        (Role.SUPER_ADMIN, Role.SUPER_ADMIN),
        (Role.SUPER_ADMIN, Role.ADMIN),
        (Role.ADMIN, Role.ADMIN),
        (Role.ADMIN, Role.SOC_MANAGER),
        (Role.ADMIN, Role.READONLY),
    ],
)
def test_can_assign_a_role_at_or_below_your_own(actor, target):
    assert_can_assign_role(actor.value, target.value)


def test_unknown_role_is_rejected():
    with pytest.raises(UserAdminError, match="not a recognized role"):
        assert_role_is_known("god_mode")
    with pytest.raises(UserAdminError):
        assert_can_assign_role(Role.SUPER_ADMIN.value, "god_mode")


# ----------------------------------------------------------------------
# Managing other users
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_cannot_modify_a_user_who_outranks_you(db_session):
    """Escalation by removal: deactivating a super_admin is still escalation."""
    org = await seed_org(db_session, "Acme", "acme")
    target = await seed_user(db_session, org, "root@acme.test", Role.SUPER_ADMIN.value)

    with pytest.raises(PrivilegeEscalationError, match="outranks your own"):
        assert_can_manage_user(Role.ADMIN.value, uuid.uuid4(), target)


@pytest.mark.asyncio
async def test_can_modify_a_lower_ranked_user(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    target = await seed_user(db_session, org, "analyst@acme.test", Role.ANALYST.value)
    assert_can_manage_user(Role.ADMIN.value, uuid.uuid4(), target)


@pytest.mark.asyncio
async def test_managing_yourself_is_always_permitted_at_this_layer(db_session):
    """Self-restrictions are expressed separately, by assert_not_self."""
    org = await seed_org(db_session, "Acme", "acme")
    target = await seed_user(db_session, org, "root@acme.test", Role.SUPER_ADMIN.value)
    assert_can_manage_user(Role.SUPER_ADMIN.value, target.id, target)


def test_self_action_is_blocked():
    actor_id = uuid.uuid4()
    with pytest.raises(UserAdminError, match="your own account"):
        assert_not_self(actor_id, actor_id, "deactivate")


def test_acting_on_someone_else_is_allowed():
    assert_not_self(uuid.uuid4(), uuid.uuid4(), "deactivate")


# ----------------------------------------------------------------------
# Last administrator protection
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_last_active_administrator_cannot_be_removed(db_session):
    """An organization with no administrator cannot be recovered through the API."""
    org = await seed_org(db_session, "Acme", "acme")
    admin = await seed_user(db_session, org, "admin@acme.test", Role.ADMIN.value)
    await seed_user(db_session, org, "analyst@acme.test", Role.ANALYST.value)

    with pytest.raises(LastAdministratorError, match="only active administrator"):
        await assert_not_last_administrator(db_session, org.id, admin, "deactivate this user")


@pytest.mark.asyncio
async def test_administrator_can_be_removed_when_another_remains(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    first = await seed_user(db_session, org, "admin1@acme.test", Role.ADMIN.value)
    await seed_user(db_session, org, "admin2@acme.test", Role.ADMIN.value)

    await assert_not_last_administrator(db_session, org.id, first, "deactivate this user")


@pytest.mark.asyncio
async def test_a_super_admin_counts_as_an_administrator(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    admin = await seed_user(db_session, org, "admin@acme.test", Role.ADMIN.value)
    await seed_user(db_session, org, "root@acme.test", Role.SUPER_ADMIN.value)

    await assert_not_last_administrator(db_session, org.id, admin, "deactivate this user")


@pytest.mark.asyncio
async def test_an_inactive_administrator_does_not_count(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    active = await seed_user(db_session, org, "admin1@acme.test", Role.ADMIN.value)
    await seed_user(db_session, org, "admin2@acme.test", Role.ADMIN.value, is_active=False)

    with pytest.raises(LastAdministratorError):
        await assert_not_last_administrator(db_session, org.id, active, "deactivate this user")


@pytest.mark.asyncio
async def test_administrators_in_another_organization_do_not_count(db_session):
    """Tenants must not keep each other alive."""
    org_a = await seed_org(db_session, "Acme", "acme")
    org_b = await seed_org(db_session, "Globex", "globex")
    admin_a = await seed_user(db_session, org_a, "admin@acme.test", Role.ADMIN.value)
    await seed_user(db_session, org_b, "admin@globex.test", Role.ADMIN.value)

    with pytest.raises(LastAdministratorError):
        await assert_not_last_administrator(db_session, org_a.id, admin_a, "deactivate this user")


@pytest.mark.asyncio
async def test_non_administrators_are_unrestricted(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    analyst = await seed_user(db_session, org, "analyst@acme.test", Role.ANALYST.value)
    await assert_not_last_administrator(db_session, org.id, analyst, "deactivate this user")


# ----------------------------------------------------------------------
# Password policy
# ----------------------------------------------------------------------

def test_short_password_is_rejected():
    with pytest.raises(WeakPasswordError, match="at least 12"):
        validate_password_strength("short1234")


@pytest.mark.parametrize(
    "password",
    [
        "password123",
        # A minimum length pushes people toward padding a common word. An
        # exact-match list would accept every one of these.
        "password12345",
        "Passw0rd!!!!!",
        "P@ssw0rd12345",
        "administrator",
        "qwertyuiop123",
        "letmein123456",
        "iloveyou12345",
    ],
)
def test_common_passwords_are_rejected_through_their_decoration(password):
    with pytest.raises(WeakPasswordError, match="too common"):
        validate_password_strength(password)


def test_password_containing_the_email_is_rejected():
    with pytest.raises(WeakPasswordError, match="email address"):
        validate_password_strength("jsmith-is-here-now", "jsmith@acme.test")


def test_low_variety_password_is_rejected():
    with pytest.raises(WeakPasswordError, match="varied enough"):
        validate_password_strength("aaaaaaaaaaaaaaaa")


def test_reasonable_passphrase_is_accepted():
    validate_password_strength("correct-horse-battery-staple", "jsmith@acme.test")


def test_generated_passwords_are_strong_and_unique():
    generated = {generate_temporary_password() for _ in range(50)}
    assert len(generated) == 50, "generated passwords must not repeat"
    for password in generated:
        validate_password_strength(password)
