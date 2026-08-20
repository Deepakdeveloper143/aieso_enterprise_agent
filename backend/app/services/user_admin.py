from __future__ import annotations

import logging
import re
import secrets
import uuid
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import Role, parse_role, role_rank
from app.exceptions import AIESOBaseError
from app.models.user import User

logger = logging.getLogger(__name__)

# Roles that can administer other users. Losing the last one leaves an
# organization unmanageable, so removal of the final holder is blocked.
ADMINISTRATIVE_ROLES: frozenset[str] = frozenset({Role.ADMIN.value, Role.SUPER_ADMIN.value})

MIN_PASSWORD_LENGTH = 12

# Compared against the password's alphabetic core rather than the literal
# string. A minimum length pushes people toward "password12345" and "Passw0rd!!",
# which an exact-match list would happily accept, so digits, symbols, and common
# letter substitutions are normalized away before the comparison.
_FORBIDDEN_PASSWORD_ROOTS: frozenset[str] = frozenset({
    "password", "administrator", "changeme", "letmein", "welcome",
    "qwerty", "qwertyuiop", "iloveyou", "admin", "adminadmin",
    "security", "aieso", "monkey", "dragon", "sunshine", "princess",
    "football", "baseball", "superman", "trustno", "starwars",
})

# Substitutions people reach for when a policy demands non-letters.
_LEET_SUBSTITUTIONS = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a", "$": "s", "!": "i",
})


_TRAILING_DECORATION_RE = re.compile(r"[^a-z]+$")


def _alphabetic_roots(password: str) -> set[str]:
    """
    Reduce a password to the letters underneath its decoration.

    Trailing digits and symbols are removed before letter substitution is
    applied, because they are padding rather than substitutions: translating
    them first turns "password123" into "passwordie" and the match is lost.

    Both the substituted and unsubstituted readings are returned, so a digit
    that is genuinely part of the word cannot hide it either.
    """
    lowered = password.strip().lower()
    trimmed = _TRAILING_DECORATION_RE.sub("", lowered)

    candidates = set()
    for variant in (trimmed, trimmed.translate(_LEET_SUBSTITUTIONS)):
        root = "".join(char for char in variant if char.isalpha())
        if root:
            candidates.add(root)
    return candidates


class UserAdminError(AIESOBaseError):
    """A user administration request violated a safety invariant."""

    def __init__(self, message: str, code: str = "USER_ADMIN_REJECTED") -> None:
        super().__init__(message, code=code)


class PrivilegeEscalationError(UserAdminError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="PRIVILEGE_ESCALATION_BLOCKED")


class LastAdministratorError(UserAdminError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="LAST_ADMINISTRATOR")


class WeakPasswordError(UserAdminError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="WEAK_PASSWORD")


# ----------------------------------------------------------------------
# Privilege boundaries
# ----------------------------------------------------------------------

def assert_role_is_known(role_value: str) -> Role:
    role = parse_role(role_value)
    if role is None:
        raise UserAdminError(
            f"'{role_value}' is not a recognized role. Valid roles: "
            + ", ".join(r.value for r in Role)
        )
    return role


def assert_can_assign_role(actor_role: str, target_role: str) -> None:
    """
    An administrator may not grant a role above their own rank.

    Without this an `admin` could create a `super_admin` and then sign in as
    it, which makes the distinction between the two roles meaningless.
    """
    assert_role_is_known(target_role)
    if role_rank(target_role) > role_rank(actor_role):
        raise PrivilegeEscalationError(
            f"You cannot assign the '{target_role}' role because it outranks your own "
            f"role '{actor_role}'."
        )


def assert_can_manage_user(actor_role: str, actor_id: uuid.UUID, target: User) -> None:
    """
    An administrator may not modify a peer who outranks them.

    Otherwise an `admin` could deactivate or demote a `super_admin`, which is
    escalation by removal rather than by promotion.
    """
    if target.id == actor_id:
        return
    if role_rank(target.role) > role_rank(actor_role):
        raise PrivilegeEscalationError(
            f"You cannot modify a user whose role '{target.role}' outranks your own "
            f"role '{actor_role}'."
        )


def assert_not_self(actor_id: uuid.UUID, target_id: uuid.UUID, action: str) -> None:
    """
    Block self-service for privilege-affecting actions.

    Self-promotion is the most direct escalation path, and self-deactivation
    locks an administrator out of their own tenant by accident.
    """
    if actor_id == target_id:
        raise UserAdminError(
            f"You cannot {action} your own account. Ask another administrator to do it.",
            code="SELF_ACTION_BLOCKED",
        )


async def assert_not_last_administrator(
    db: AsyncSession,
    organization_id: uuid.UUID,
    target: User,
    reason: str,
) -> None:
    """
    Refuse to remove the final active administrator of an organization.

    An organization with no administrator cannot create users, adjust policy,
    or approve remediation at manager level — it is effectively bricked, and
    recovering requires direct database access.
    """
    if target.role not in ADMINISTRATIVE_ROLES or not target.is_active:
        return

    result = await db.execute(
        select(func.count())
        .select_from(User)
        .where(
            User.organization_id == organization_id,
            User.role.in_(ADMINISTRATIVE_ROLES),
            User.is_active.is_(True),
            User.id != target.id,
        )
    )
    remaining = result.scalar_one()

    if remaining == 0:
        raise LastAdministratorError(
            f"Cannot {reason}: this is the only active administrator in the organization. "
            f"Promote another user to administrator first."
        )


# ----------------------------------------------------------------------
# Passwords
# ----------------------------------------------------------------------

def validate_password_strength(password: str, email: Optional[str] = None) -> None:
    # Checked before length, so padding a common word to reach the minimum
    # gets the specific message rather than appearing to be a length problem.
    if _alphabetic_roots(password) & _FORBIDDEN_PASSWORD_ROOTS:
        raise WeakPasswordError("That password is too common. Choose a different one.")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise WeakPasswordError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
        )

    normalized = password.strip().lower()
    if email:
        local_part = email.split("@")[0].lower()
        if local_part and local_part in normalized:
            raise WeakPasswordError(
                "Password must not contain your email address."
            )

    # A single repeated character satisfies any length requirement without
    # adding entropy.
    if len(set(password)) < 5:
        raise WeakPasswordError("Password is not varied enough. Use a longer passphrase.")


def generate_temporary_password() -> str:
    """
    A random initial password for an administrator-created account.

    Returned once at creation and never stored in plaintext. The account is
    flagged to require a change at first sign-in, so the administrator never
    retains working credentials for a user they provisioned.
    """
    return secrets.token_urlsafe(18)
