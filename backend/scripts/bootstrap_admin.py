"""
Create the first organization and administrator.

Every user-management endpoint requires an existing administrator, so the first
account cannot be created through the API. This script closes that gap and is
intentionally the only path that can mint an administrator without one.

Usage:
    python -m scripts.bootstrap_admin --org "Acme Corp" --email admin@acme.internal
    python -m scripts.bootstrap_admin --org "Acme Corp" --email admin@acme.internal --role super_admin

The password is read from the AIESO_BOOTSTRAP_PASSWORD environment variable, or
generated and printed once if unset. Passing it as a command-line argument is
deliberately not supported: arguments are visible in the process list and shell
history.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys
from datetime import datetime, timezone

from sqlalchemy import func, select

from app.core.permissions import Role
from app.core.security import hash_password
from app.database import get_session_factory
from app.models.organization import Organization
from app.models.user import User
from app.services.user_admin import (
    UserAdminError,
    generate_temporary_password,
    validate_password_strength,
)

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def slugify(name: str) -> str:
    return _SLUG_RE.sub("-", name.lower()).strip("-") or "organization"


def _upgrade_to_head() -> None:
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    backend_dir = Path(__file__).resolve().parent.parent
    config = Config(str(backend_dir / "alembic.ini"))
    config.set_main_option("script_location", str(backend_dir / "migrations"))
    command.upgrade(config, "head")


async def bootstrap(org_name: str, email: str, role: str, create_schema: bool) -> int:
    email = email.lower().strip()

    if role not in (Role.ADMIN.value, Role.SUPER_ADMIN.value):
        print(f"error: --role must be 'admin' or 'super_admin', got '{role}'", file=sys.stderr)
        return 2

    password = os.environ.get("AIESO_BOOTSTRAP_PASSWORD")
    generated = password is None
    if generated:
        password = generate_temporary_password()
    else:
        try:
            validate_password_strength(password, email)
        except UserAdminError as exc:
            print(f"error: {exc.message}", file=sys.stderr)
            return 2

    if create_schema:
        # Runs the same migrations a production deploy does, rather than
        # create_all, so a bootstrapped database is identical to a migrated one.
        await asyncio.to_thread(_upgrade_to_head)
        print("Applied migrations to head.")

    session_factory = get_session_factory()
    async with session_factory() as db:
        existing_user = await db.execute(select(User).where(User.email == email))
        if existing_user.scalar_one_or_none() is not None:
            print(f"error: a user with the email '{email}' already exists", file=sys.stderr)
            return 1

        slug = slugify(org_name)
        org_row = await db.execute(select(Organization).where(Organization.slug == slug))
        org = org_row.scalar_one_or_none()

        if org is None:
            org = Organization(name=org_name, slug=slug)
            db.add(org)
            await db.flush()
            print(f"Created organization '{org_name}' (slug: {slug})")
        else:
            print(f"Using existing organization '{org.name}' (slug: {slug})")

            admin_count = await db.execute(
                select(func.count())
                .select_from(User)
                .where(
                    User.organization_id == org.id,
                    User.role.in_([Role.ADMIN.value, Role.SUPER_ADMIN.value]),
                    User.is_active.is_(True),
                )
            )
            if admin_count.scalar_one() > 0:
                print(
                    "error: this organization already has an active administrator. "
                    "Create further users through POST /api/v1/users so the action is "
                    "authenticated and audited.",
                    file=sys.stderr,
                )
                return 1

        user = User(
            organization_id=org.id,
            email=email,
            hashed_password=hash_password(password),
            role=role,
            is_active=True,
            # The bootstrap password is printed to a terminal and may persist in
            # scrollback or CI logs, so it is never a durable credential.
            must_change_password=True,
            password_changed_at=datetime.now(timezone.utc),
        )
        db.add(user)
        await db.commit()

        print(f"Created {role} '{email}'")

    print()
    if generated:
        print("  Temporary password:", password)
        print()
    print("  This password must be changed at first sign-in. Until it is, the account")
    print("  can only call GET /api/v1/auth/me and POST /api/v1/auth/change-password.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Create the first AI-ESO organization and administrator.")
    parser.add_argument("--org", required=True, help="Organization name")
    parser.add_argument("--email", required=True, help="Administrator email address")
    parser.add_argument(
        "--role",
        default=Role.ADMIN.value,
        help="admin (default) or super_admin",
    )
    parser.add_argument(
        "--create-schema",
        action="store_true",
        help="Create database tables first (development only; use migrations in production)",
    )
    args = parser.parse_args()

    return asyncio.run(bootstrap(args.org, args.email, args.role, args.create_schema))


if __name__ == "__main__":
    raise SystemExit(main())
