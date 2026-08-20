from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.organization import Organization
from app.models.user import User

# Hashing is deliberately slow, so every seeded user shares one precomputed
# hash rather than paying the bcrypt cost per fixture.
PASSWORD = "a-sufficiently-long-password"
_PASSWORD_HASH = hash_password(PASSWORD)


async def seed_org(db: AsyncSession, name: str, slug: str) -> Organization:
    org = Organization(name=name, slug=slug)
    db.add(org)
    await db.flush()
    return org


async def seed_user(
    db: AsyncSession,
    org: Organization,
    email: str,
    role: str,
    is_active: bool = True,
) -> User:
    user = User(
        organization_id=org.id,
        email=email,
        hashed_password=_PASSWORD_HASH,
        role=role,
        is_active=is_active,
    )
    db.add(user)
    await db.flush()
    return user
