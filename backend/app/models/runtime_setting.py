from __future__ import annotations

from typing import Optional

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType


class RuntimeSetting(AuditableMixin, Base):
    """
    A single operator-tunable configuration value, persisted so a runtime
    change survives a restart.

    This table is deliberately small and allowlisted. It is *not* a general
    key/value store for environment variables: only the keys the settings
    service recognizes are ever written here, and secrets (API keys, database
    passwords, JWT secrets, private keys) are never stored in it — those stay
    owned by the environment and the vault. The value is wrapped in a JSON
    object (`{"v": ...}`) so a scalar of any type round-trips through the JSONB
    column without a separate type column.
    """

    __tablename__ = "runtime_settings"

    key: Mapped[str] = mapped_column(String(100), unique=True, index=True, nullable=False)
    value: Mapped[dict] = mapped_column(JSONBType, nullable=False, default=dict)
    # Who last wrote it — an email, recorded for the settings history view. The
    # authoritative, immutable record of the change is the AuditLog row.
    updated_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    def __repr__(self) -> str:
        return f"<RuntimeSetting key={self.key!r}>"
