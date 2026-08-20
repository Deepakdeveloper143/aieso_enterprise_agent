from __future__ import annotations

import uuid
from datetime import timedelta

import jwt
import pytest

from app.config import get_settings
from app.core.permissions import (
    Permission,
    Role,
    can_approve_risk,
    has_permission,
    permissions_for,
    role_rank,
)
from app.core.security import (
    INSECURE_SECRET_KEYS,
    TokenError,
    TokenType,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    validate_secret_key,
    verify_password,
)

settings = get_settings()


# ----------------------------------------------------------------------
# Password hashing
# ----------------------------------------------------------------------

def test_password_round_trip():
    hashed = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", hashed)
    assert not verify_password("wrong password", hashed)


def test_hash_is_salted():
    a = hash_password("same-password")
    b = hash_password("same-password")
    assert a != b, "identical passwords must not produce identical hashes"
    assert verify_password("same-password", a)
    assert verify_password("same-password", b)


def test_long_passwords_remain_distinct():
    """
    bcrypt truncates at 72 bytes. Without pre-hashing, two passwords sharing a
    72-byte prefix would be interchangeable.
    """
    base = "A" * 72
    hashed = hash_password(base + "first-suffix")
    assert verify_password(base + "first-suffix", hashed)
    assert not verify_password(base + "second-suffix", hashed)


def test_verify_against_missing_hash_is_false():
    assert verify_password("anything", None) is False
    assert verify_password("anything", "") is False


def test_empty_password_is_rejected():
    with pytest.raises(ValueError):
        hash_password("")


# ----------------------------------------------------------------------
# Tokens
# ----------------------------------------------------------------------

@pytest.fixture
def identity():
    return uuid.uuid4(), uuid.uuid4(), "analyst", "user@corp.test"


def test_access_token_round_trip(identity):
    user_id, org_id, role, email = identity
    token, jti, expires = create_access_token(user_id, org_id, role, email)

    claims = decode_token(token, TokenType.ACCESS)
    assert claims.user_id == user_id
    assert claims.organization_id == org_id
    assert claims.role == role
    assert claims.jti == jti


def test_refresh_token_cannot_be_used_as_access_token(identity):
    """A long-lived refresh token must not grant API access directly."""
    token, _, _ = create_refresh_token(*identity)
    with pytest.raises(TokenError, match="expected a access token"):
        decode_token(token, TokenType.ACCESS)


def test_access_token_cannot_be_used_to_refresh(identity):
    token, _, _ = create_access_token(*identity)
    with pytest.raises(TokenError, match="expected a refresh token"):
        decode_token(token, TokenType.REFRESH)


def test_tampered_token_is_rejected(identity):
    token, _, _ = create_access_token(*identity)
    head, payload, signature = token.split(".")
    forged = f"{head}.{payload}.{'A' * len(signature)}"
    with pytest.raises(TokenError):
        decode_token(forged, TokenType.ACCESS)


def test_token_signed_with_another_key_is_rejected(identity):
    user_id, org_id, role, email = identity
    forged = jwt.encode(
        {
            "sub": str(user_id),
            "org": str(org_id),
            "role": "super_admin",
            "email": email,
            "type": "access",
            "jti": "forged",
            "exp": 9_999_999_999,
        },
        "an-attacker-chosen-key",
        algorithm="HS256",
    )
    with pytest.raises(TokenError):
        decode_token(forged, TokenType.ACCESS)


def test_unsigned_none_algorithm_token_is_rejected(identity):
    """
    The classic JWT bypass: an attacker sets alg=none and drops the signature.
    Pinning the algorithm on decode is what defeats it.
    """
    user_id, org_id, _, email = identity
    forged = jwt.encode(
        {
            "sub": str(user_id),
            "org": str(org_id),
            "role": "super_admin",
            "email": email,
            "type": "access",
            "jti": "forged",
            "exp": 9_999_999_999,
        },
        key="",
        algorithm="none",
    )
    with pytest.raises(TokenError):
        decode_token(forged, TokenType.ACCESS)


def test_expired_token_is_rejected(identity, monkeypatch):
    user_id, org_id, role, email = identity
    monkeypatch.setattr(settings, "access_token_expire_minutes", -1)
    token, _, _ = create_access_token(user_id, org_id, role, email)
    with pytest.raises(TokenError, match="expired"):
        decode_token(token, TokenType.ACCESS)


def test_each_token_has_a_unique_jti(identity):
    first, jti_a, _ = create_refresh_token(*identity)
    second, jti_b, _ = create_refresh_token(*identity)
    assert jti_a != jti_b, "reused jti would break rotation and revocation"


def test_issued_at_has_sub_second_precision(identity):
    """
    `iat` is compared against password_changed_at to invalidate tokens issued
    before a password change. A whole-second `iat` made that comparison depend
    on millisecond alignment, so a change could silently fail to invalidate.
    """
    token, _, _ = create_access_token(*identity)
    issued_at = decode_token(token, TokenType.ACCESS).issued_at

    assert issued_at.microsecond != 0 or issued_at.timestamp() % 1 != 0, (
        "iat was truncated to a whole second"
    )


def test_password_change_immediately_after_issuance_invalidates_the_token(identity):
    """The window between issuing a token and changing a password must be zero."""
    from app.api.deps import _password_changed_after

    token, _, _ = create_access_token(*identity)
    claims = decode_token(token, TokenType.ACCESS)

    # A change one millisecond later must still invalidate.
    changed_at = claims.issued_at + timedelta(milliseconds=1)
    assert _password_changed_after(changed_at, claims.issued_at) is True

    # A change before issuance must not.
    assert _password_changed_after(claims.issued_at - timedelta(seconds=5), claims.issued_at) is False
    assert _password_changed_after(None, claims.issued_at) is False


def test_token_hash_is_deterministic_and_not_the_token(identity):
    token, _, _ = create_access_token(*identity)
    assert hash_token(token) == hash_token(token)
    assert token not in hash_token(token)


# ----------------------------------------------------------------------
# Secret key validation
# ----------------------------------------------------------------------

@pytest.mark.parametrize("weak", sorted(INSECURE_SECRET_KEYS))
def test_placeholder_secret_keys_are_refused(weak):
    with pytest.raises(RuntimeError, match="placeholder"):
        validate_secret_key(weak)


def test_short_secret_is_refused_outside_debug():
    with pytest.raises(RuntimeError, match="at least"):
        validate_secret_key("short-but-not-a-placeholder", debug=False)


def test_short_secret_is_tolerated_in_debug():
    validate_secret_key("short-but-not-a-placeholder", debug=True)


def test_strong_secret_passes():
    validate_secret_key("x" * 48, debug=False)


# ----------------------------------------------------------------------
# RBAC
# ----------------------------------------------------------------------

def test_readonly_cannot_decide_approvals():
    assert not has_permission(Role.READONLY.value, Permission.APPROVAL_DECIDE)
    assert not has_permission(Role.READONLY.value, Permission.SCAN_RUN)
    assert has_permission(Role.READONLY.value, Permission.FINDING_READ)


def test_executive_is_read_only():
    for permission in (
        Permission.SCAN_RUN,
        Permission.APPROVAL_DECIDE,
        Permission.REMEDIATION_EXECUTE,
        Permission.USER_MANAGE,
    ):
        assert not has_permission(Role.EXECUTIVE.value, permission)
    assert has_permission(Role.EXECUTIVE.value, Permission.REPORT_READ)


def test_analyst_can_operate_but_not_execute_remediation():
    assert has_permission(Role.ANALYST.value, Permission.SCAN_RUN)
    assert has_permission(Role.ANALYST.value, Permission.APPROVAL_DECIDE)
    assert not has_permission(Role.ANALYST.value, Permission.REMEDIATION_EXECUTE)
    assert not has_permission(Role.ANALYST.value, Permission.USER_MANAGE)


def test_soc_manager_can_execute_remediation():
    assert has_permission(Role.SOC_MANAGER.value, Permission.REMEDIATION_EXECUTE)
    assert not has_permission(Role.SOC_MANAGER.value, Permission.USER_MANAGE)


def test_super_admin_holds_every_permission():
    assert permissions_for(Role.SUPER_ADMIN.value) == set(Permission)


def test_unknown_role_gets_no_permissions():
    assert permissions_for("wizard") == set()
    assert role_rank("wizard") == -1
    assert not has_permission("wizard", Permission.FINDING_READ)


def test_roles_are_cumulative_up_the_hierarchy():
    ordered = [Role.READONLY, Role.EXECUTIVE, Role.ANALYST, Role.SOC_MANAGER, Role.ADMIN]
    for lower, higher in zip(ordered, ordered[1:]):
        assert permissions_for(lower.value) <= permissions_for(higher.value), (
            f"{higher.value} should retain everything {lower.value} has"
        )


# ----------------------------------------------------------------------
# Risk-tiered approval authority
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "role,risk,allowed",
    [
        (Role.ANALYST, "low", True),
        (Role.ANALYST, "medium", True),
        (Role.ANALYST, "high", False),
        (Role.ANALYST, "critical", False),
        (Role.SOC_MANAGER, "critical", True),
        (Role.ADMIN, "critical", True),
        (Role.READONLY, "low", False),
        (Role.EXECUTIVE, "low", False),
    ],
)
def test_risk_tiered_approval_authority(role, risk, allowed):
    assert can_approve_risk(role.value, risk) is allowed


def test_unknown_risk_level_requires_the_higher_authority():
    """An unclassified action is not evidence that it is safe."""
    assert can_approve_risk(Role.ANALYST.value, "not-a-band") is False
    assert can_approve_risk(Role.ANALYST.value, None) is False
    assert can_approve_risk(Role.SOC_MANAGER.value, "not-a-band") is True
