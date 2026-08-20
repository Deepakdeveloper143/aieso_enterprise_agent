from __future__ import annotations

"""
The secure control plane behind the Settings Center.

Two rules shape everything here:

1.  **Never a general environment editor.** The only values that can be written
    are an explicit, typed allowlist (`AI_RUNTIME_KEYS`). A key the allowlist
    does not name is rejected — there is no `set(arbitrary_name, value)` path.

2.  **Secrets are read-only to the browser.** The Groq API key, the database
    password, the JWT secret and any private key stay owned by the environment
    and the vault. This module can report whether such a secret is *configured*
    and show a masked shape of it, but it never returns the value and never
    accepts a new one over the settings API.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.models.runtime_setting import RuntimeSetting
from app.services.secret_box import open_sealed, seal

# The runtime_settings row that holds the sealed Groq API key. Deliberately
# NOT in AI_RUNTIME_KEYS: it is not an allowlisted plaintext setting, it is a
# sealed secret handled through its own dedicated path and never returned.
_GROQ_KEY_ROW = "groq_api_key_sealed"


class SettingValidationError(ValueError):
    """A proposed value failed validation. The message is safe to show a user."""


# ---------------------------------------------------------------------------
# Secret masking
# ---------------------------------------------------------------------------


def mask_secret(value: Optional[str]) -> str:
    """
    A shape an operator can recognize without the value being recoverable.

    Shows the last four characters of anything long enough that the tail is not
    itself sensitive, and only dots otherwise. Never returns the full value.
    """
    if not value:
        return ""
    if len(value) <= 8:
        return "•" * 8
    return "•" * 8 + value[-4:]


def mask_database_url(url: str) -> str:
    """
    Render a database URL with its password replaced by dots.

    Parsed with the standard URL splitter rather than a regex so an embedded
    '@' or ':' in the host or database name does not expose the password by
    confusing the boundary. Returns a best-effort masked string; on any parse
    trouble it degrades to a fully-masked authority rather than risking a leak.
    """
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "•••••"
    if not parts.hostname:
        return url  # No authority section, so no embedded credentials.

    userinfo = ""
    if parts.username:
        userinfo = parts.username
        if parts.password:
            userinfo += ":" + "•" * 6
        userinfo += "@"
    host = parts.hostname
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{userinfo}{host}{port}{parts.path}"


@dataclass(frozen=True)
class DatabaseDescriptor:
    driver: str
    host: Optional[str]
    port: Optional[int]
    database: Optional[str]
    masked_url: str


def describe_database(url: str) -> DatabaseDescriptor:
    """Break a database URL into its non-secret parts for display."""
    try:
        parts = urlsplit(url)
        db_name = parts.path.lstrip("/") or None
        return DatabaseDescriptor(
            driver=parts.scheme or "unknown",
            host=parts.hostname,
            port=parts.port,
            database=db_name,
            masked_url=mask_database_url(url),
        )
    except ValueError:
        return DatabaseDescriptor("unknown", None, None, None, "•••••")


# ---------------------------------------------------------------------------
# The writable allowlist
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RuntimeKey:
    """One allowlisted, typed, runtime-tunable setting."""

    name: str
    validate: Callable[[Any], Any]
    # Whether a live process picks the change up without a restart. Every key
    # here is runtime; the field is explicit so the UI can label it honestly.
    runtime: bool = True


def _validate_groq_model(value: Any) -> str:
    if not isinstance(value, str):
        raise SettingValidationError("groq_model must be a string.")
    text = value.strip()
    if not text or len(text) > 200:
        raise SettingValidationError("groq_model must be between 1 and 200 characters.")
    # Model identifiers are provider slugs: letters, digits and a small set of
    # separators. Rejecting anything else keeps free text out of the value that
    # is handed straight to the provider client.
    if any(ch.isspace() for ch in text):
        raise SettingValidationError("groq_model must not contain whitespace.")
    return text


def _validate_temperature(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise SettingValidationError("groq_temperature must be a number.")
    if not 0.0 <= number <= 2.0:
        raise SettingValidationError("groq_temperature must be between 0.0 and 2.0.")
    return number


def _validate_max_tokens(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SettingValidationError("groq_max_tokens must be an integer.")
    if not 1 <= value <= 32768:
        raise SettingValidationError("groq_max_tokens must be between 1 and 32768.")
    return value


AI_RUNTIME_KEYS: dict[str, RuntimeKey] = {
    "groq_model": RuntimeKey("groq_model", _validate_groq_model),
    "groq_temperature": RuntimeKey("groq_temperature", _validate_temperature),
    "groq_max_tokens": RuntimeKey("groq_max_tokens", _validate_max_tokens),
}


# ---------------------------------------------------------------------------
# Reading and writing the runtime store
# ---------------------------------------------------------------------------


async def _load_overrides(db: AsyncSession, keys: set[str]) -> dict[str, Any]:
    rows = (
        await db.execute(select(RuntimeSetting).where(RuntimeSetting.key.in_(keys)))
    ).scalars().all()
    return {row.key: row.value.get("v") for row in rows if isinstance(row.value, dict)}


async def effective_ai_config(
    db: AsyncSession, settings: Optional[Settings] = None
) -> dict[str, Any]:
    """
    The AI parameters actually in force: environment defaults overlaid with any
    persisted runtime overrides. The API key is intentionally absent — callers
    that need to know whether it is configured ask separately.
    """
    settings = settings or get_settings()
    effective: dict[str, Any] = {
        "groq_model": settings.groq_model,
        "groq_temperature": settings.groq_temperature,
        "groq_max_tokens": settings.groq_max_tokens,
    }
    overrides = await _load_overrides(db, set(AI_RUNTIME_KEYS))
    for key, value in overrides.items():
        if value is not None:
            effective[key] = value
    return effective


async def apply_ai_settings(
    db: AsyncSession, updates: dict[str, Any], actor_email: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Validate and persist an allowlisted set of AI runtime settings.

    Returns `(before, after)` covering only the keys that changed, for the
    audit record. Raises `SettingValidationError` for an unknown key or a value
    that fails its type/range check — nothing is written when validation fails.
    Does not touch the live LLM client; the caller reloads it after the
    transaction commits so a rolled-back write never reaches a running client.
    """
    if not updates:
        raise SettingValidationError("No settings provided.")

    unknown = set(updates) - set(AI_RUNTIME_KEYS)
    if unknown:
        raise SettingValidationError(
            f"Unknown or non-configurable setting(s): {', '.join(sorted(unknown))}."
        )

    before = await effective_ai_config(db)
    validated: dict[str, Any] = {}
    for key, raw in updates.items():
        validated[key] = AI_RUNTIME_KEYS[key].validate(raw)

    existing = {
        row.key: row
        for row in (
            await db.execute(
                select(RuntimeSetting).where(RuntimeSetting.key.in_(set(validated)))
            )
        ).scalars().all()
    }
    for key, value in validated.items():
        row = existing.get(key)
        if row is None:
            db.add(RuntimeSetting(key=key, value={"v": value}, updated_by=actor_email))
        else:
            row.value = {"v": value}
            row.updated_by = actor_email
    await db.flush()

    # Report only the keys that actually moved, so the audit before/after is not
    # cluttered with unchanged values.
    changed_before = {k: before[k] for k in validated if before.get(k) != validated[k]}
    changed_after = {k: validated[k] for k in validated if before.get(k) != validated[k]}
    return changed_before, changed_after


# ---------------------------------------------------------------------------
# The Groq API key: a sealed, runtime-settable secret
# ---------------------------------------------------------------------------


def validate_api_key_format(value: Any) -> str:
    """
    A cheap sanity check before anything touches the provider.

    Deliberately not a pattern match on a specific vendor prefix — the real
    validation is the provider round-trip the caller performs next. This only
    refuses the obviously-wrong: empty, absurdly long, or containing whitespace.
    """
    if not isinstance(value, str):
        raise SettingValidationError("groq_api_key must be a string.")
    text = value.strip()
    if not 8 <= len(text) <= 512:
        raise SettingValidationError("groq_api_key must be between 8 and 512 characters.")
    if any(ch.isspace() for ch in text):
        raise SettingValidationError("groq_api_key must not contain whitespace.")
    return text


async def store_groq_api_key(db: AsyncSession, api_key: str, actor_email: str) -> None:
    """
    Seal and persist the Groq API key. Never returns it, never logs it.

    The value stored is AES-GCM ciphertext; the plaintext key exists only in
    memory for the duration of this call and inside the live LLM client the
    caller reloads afterwards.
    """
    sealed = seal(api_key)
    now = datetime.now(timezone.utc).isoformat()
    row = (
        await db.execute(select(RuntimeSetting).where(RuntimeSetting.key == _GROQ_KEY_ROW))
    ).scalar_one_or_none()
    payload = {"v": sealed, "updated_at": now}
    if row is None:
        db.add(RuntimeSetting(key=_GROQ_KEY_ROW, value=payload, updated_by=actor_email))
    else:
        row.value = payload
        row.updated_by = actor_email
    await db.flush()


async def read_stored_groq_api_key(db: AsyncSession) -> Optional[str]:
    """The runtime-set Groq key in plaintext, or None if none is stored."""
    row = (
        await db.execute(select(RuntimeSetting).where(RuntimeSetting.key == _GROQ_KEY_ROW))
    ).scalar_one_or_none()
    if row is None or not isinstance(row.value, dict):
        return None
    sealed = row.value.get("v")
    return open_sealed(sealed) if sealed else None


async def groq_key_metadata(db: AsyncSession) -> dict[str, Any]:
    """Non-secret facts about the stored key: whether it exists and when set."""
    row = (
        await db.execute(select(RuntimeSetting).where(RuntimeSetting.key == _GROQ_KEY_ROW))
    ).scalar_one_or_none()
    if row is None or not isinstance(row.value, dict):
        return {"stored": False, "updated_at": None, "updated_by": None}
    return {
        "stored": True,
        "updated_at": row.value.get("updated_at"),
        "updated_by": row.updated_by,
    }


async def effective_groq_api_key(db: AsyncSession, settings: Optional[Settings] = None) -> str:
    """
    The key actually in force: the runtime-stored one if present, else the
    environment's. This is what the LLM client and connection test must use, so
    a just-saved key takes effect rather than the stale environment value.
    """
    stored = await read_stored_groq_api_key(db)
    if stored:
        return stored
    return (settings or get_settings()).groq_api_key
