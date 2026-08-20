from __future__ import annotations

from sqlalchemy import JSON, Uuid
from sqlalchemy.dialects.postgresql import JSONB

# Portable column types.
# Production targets Supabase PostgreSQL (native JSONB/UUID); the test suite
# runs on SQLite, which needs the generic fallbacks these variants provide.

JSONBType = JSONB().with_variant(JSON(), "sqlite")
UUIDType = Uuid(as_uuid=True)
