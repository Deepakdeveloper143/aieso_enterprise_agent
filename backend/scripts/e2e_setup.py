"""
Stand up a throwaway SQLite database with one admin, for a local end-to-end run.

This is not a migration path — production builds its schema from Alembic against
PostgreSQL. It mirrors exactly what the test suite does (register the mappers,
then Base.metadata.create_all) so a browser E2E can run against the real app
without a PostgreSQL server. The database it creates is disposable.
"""
from __future__ import annotations

import asyncio
import os

from sqlalchemy import select

import app.models  # noqa: F401 — registers every mapper before create_all
from app.core.security import hash_password
from app.database import Base, get_engine, get_session_factory
from app.models.organization import Organization
from app.models.user import User

ADMIN_EMAIL = "admin@aieso.local"
ADMIN_PASSWORD = "Aieso-E2E-Passw0rd!"


async def main() -> None:
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = get_session_factory()
    async with factory() as session:
        existing = (
            await session.execute(select(User).where(User.email == ADMIN_EMAIL))
        ).scalar_one_or_none()
        if existing is None:
            org = Organization(name="E2E Org", slug="e2e-org")
            session.add(org)
            await session.flush()
            user = User(
                organization_id=org.id,
                email=ADMIN_EMAIL,
                hashed_password=hash_password(ADMIN_PASSWORD),
                role="admin",
                is_active=True,
            )
            # Skip the first-login password change so the E2E can sign straight in.
            if hasattr(user, "must_change_password"):
                user.must_change_password = False
            session.add(user)
            await session.commit()
            print("seeded admin user")
        else:
            print("admin user already present")

    await engine.dispose()
    print(f"E2E_READY url={os.environ.get('DATABASE_URL')} email={ADMIN_EMAIL}")


if __name__ == "__main__":
    asyncio.run(main())
