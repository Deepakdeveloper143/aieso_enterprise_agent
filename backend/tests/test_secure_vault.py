from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.agents.vault import (
    DerivedKeyProvider,
    SecretNotFound,
    SecureVaultAgent,
    VaultAccessDenied,
    VaultError,
    VaultSealError,
    VaultService,
    generate_recovery_id,
    hash_recovery_id,
    looks_like_recovery_id,
    normalize_recovery_id,
    reset_key_provider,
)
from app.core.base_agent import AgentTask
from app.models.vault import ProtectedDocument, VaultAccessLog, VaultSecret
from tests.factories import seed_org

_SECRET_KEY = "test-secret-key-long-enough-for-the-production-guard-value"


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "secret_key", _SECRET_KEY)
    reset_key_provider()
    yield
    reset_key_provider()


@pytest.fixture
async def org(db_session):
    return await seed_org(db_session, "Acme Corp", "acme")


@pytest.fixture
def vault(db_session):
    return VaultService(db_session)


# ======================================================================
# Recovery identifiers
# ======================================================================

def test_a_recovery_id_is_grouped_and_prefixed():
    """These are read aloud and typed back in under pressure."""
    value = generate_recovery_id()
    assert value.startswith("AIESO-")
    assert value.count("-") == 6
    assert looks_like_recovery_id(value)


def test_recovery_ids_are_unique():
    assert len({generate_recovery_id() for _ in range(200)}) == 200


def test_a_recovery_id_hashes_the_same_however_it_was_typed():
    value = generate_recovery_id()
    assert hash_recovery_id(value) == hash_recovery_id(value.lower().replace("-", " "))
    assert normalize_recovery_id(" aieso-abcd-efgh ") == "AIESOABCDEFGH"


def test_a_recovery_id_is_not_recoverable_from_its_hash():
    value = generate_recovery_id()
    digest = hash_recovery_id(value)
    assert normalize_recovery_id(value) not in digest
    assert len(digest) == 64


# ======================================================================
# Storage and retrieval
# ======================================================================

async def test_a_secret_round_trips(vault, org):
    await vault.put_secret(org.id, "smtp/password", "correct-horse-battery")
    value = await vault.read_secret(org.id, "smtp/password", actor_role="admin")
    assert value == "correct-horse-battery"


async def test_the_ciphertext_does_not_contain_the_plaintext(db_session, vault, org):
    await vault.put_secret(org.id, "api/key", "PLAINTEXT-SENTINEL-VALUE")
    stored = (await db_session.execute(select(VaultSecret))).scalar_one()
    assert "PLAINTEXT-SENTINEL-VALUE" not in str(stored.envelope)


async def test_metadata_never_carries_the_value(vault, org):
    """
    The listing type cannot hold plaintext, so it cannot leak one into a log
    line or an API response by accident.
    """
    await vault.put_secret(org.id, "api/key", "PLAINTEXT-SENTINEL-VALUE")
    listing = await vault.list_secrets(org.id)

    assert "PLAINTEXT-SENTINEL-VALUE" not in str([m.to_dict() for m in listing])
    assert "PLAINTEXT-SENTINEL-VALUE" not in repr(listing)


async def test_a_repr_says_nothing_about_the_value(db_session, vault, org):
    """A repr lands in tracebacks — exactly where a secret must not appear."""
    await vault.put_secret(org.id, "api/key", "PLAINTEXT-SENTINEL-VALUE")
    stored = (await db_session.execute(select(VaultSecret))).scalar_one()
    assert "PLAINTEXT-SENTINEL-VALUE" not in repr(stored)


async def test_rewriting_a_secret_is_a_rotation(vault, org):
    first = await vault.put_secret(org.id, "api/key", "original")
    second = await vault.put_secret(org.id, "api/key", "replacement")

    assert second.version == first.version + 1
    assert second.content_hash != first.content_hash
    assert await vault.read_secret(org.id, "api/key", actor_role="admin") == "replacement"


async def test_an_unknown_secret_is_reported_as_missing(vault, org):
    with pytest.raises(SecretNotFound):
        await vault.read_secret(org.id, "does/not/exist", actor_role="admin")


async def test_an_empty_secret_is_refused(vault, org):
    with pytest.raises(VaultError):
        await vault.put_secret(org.id, "api/key", "")
    with pytest.raises(VaultError):
        await vault.put_secret(org.id, "   ", "value")


async def test_deleting_destroys_the_value_but_keeps_the_history(
    db_session, vault, org
):
    """A deletion must not erase the record of who read the value while it existed."""
    await vault.put_secret(org.id, "api/key", "SENTINEL")
    await vault.read_secret(org.id, "api/key", actor_role="admin")

    assert await vault.delete_secret(org.id, "api/key") is True

    stored = (await db_session.execute(select(VaultSecret))).scalar_one()
    assert stored.is_active is False
    assert stored.envelope == {}

    logs = (await db_session.execute(select(VaultAccessLog))).scalars().all()
    assert any(log.action == "read" for log in logs)


# ======================================================================
# Authorization
# ======================================================================

async def test_an_unprivileged_role_cannot_read_an_unrestricted_secret(vault, org):
    """
    The restrictive default is deliberate — the failure mode of a permissive
    one is silent and total.
    """
    await vault.put_secret(org.id, "prod/root", "jewels")

    for role in ("readonly", "analyst", "soc_manager"):
        with pytest.raises(VaultAccessDenied):
            await vault.read_secret(org.id, "prod/root", actor_role=role)

    assert await vault.read_secret(org.id, "prod/root", actor_role="admin") == "jewels"


async def test_an_allowlist_overrides_the_default(vault, org):
    await vault.put_secret(org.id, "team/key", "shared", allowed_roles=["analyst"])

    assert await vault.read_secret(org.id, "team/key", actor_role="analyst") == "shared"
    with pytest.raises(VaultAccessDenied):
        await vault.read_secret(org.id, "team/key", actor_role="soc_manager")


async def test_a_machine_caller_needs_an_explicit_allowlist(vault, org):
    """
    A non-user actor has no rank to compare. Defaulting it to allowed would make
    every internal component a universal reader.
    """
    await vault.put_secret(org.id, "smtp/password", "value")

    with pytest.raises(VaultAccessDenied):
        await vault.read_secret(
            org.id, "smtp/password", actor_type="service", actor_role="notification"
        )

    await vault.put_secret(
        org.id, "smtp/password", "value", allowed_roles=["notification"]
    )
    assert (
        await vault.read_secret(
            org.id, "smtp/password", actor_type="service", actor_role="notification"
        )
        == "value"
    )


async def test_a_caller_with_no_role_is_refused(vault, org):
    await vault.put_secret(org.id, "api/key", "value")
    with pytest.raises(VaultAccessDenied):
        await vault.read_secret(org.id, "api/key", actor_role=None)


async def test_an_expired_secret_cannot_be_read(vault, org):
    await vault.put_secret(
        org.id,
        "api/key",
        "value",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    with pytest.raises(VaultAccessDenied):
        await vault.read_secret(org.id, "api/key", actor_role="admin")


async def test_secrets_never_cross_organizations(db_session, vault, org):
    other = await seed_org(db_session, "Globex", "globex")
    await vault.put_secret(org.id, "api/key", "acme-only")

    with pytest.raises(SecretNotFound):
        await vault.read_secret(other.id, "api/key", actor_role="admin")


# ======================================================================
# Envelope binding
# ======================================================================

async def test_a_ciphertext_moved_to_another_row_cannot_be_read(
    db_session, vault, org
):
    """
    The attack this binding exists to stop: an attacker with database write
    access copies a high-value ciphertext into a low-privilege row to read it
    through weaker access rules.
    """
    await vault.put_secret(
        org.id, "prod/root-password", "CROWN-JEWELS", allowed_roles=["super_admin"]
    )
    await vault.put_secret(org.id, "dev/scratch", "harmless", allowed_roles=["analyst"])

    rows = {s.name: s for s in (await db_session.execute(select(VaultSecret))).scalars()}
    rows["dev/scratch"].envelope = dict(rows["prod/root-password"].envelope)
    await db_session.flush()

    with pytest.raises(Exception) as exc_info:
        await vault.read_secret(org.id, "dev/scratch", actor_role="analyst")
    assert "CROWN-JEWELS" not in str(exc_info.value)


# ======================================================================
# Key management
# ======================================================================

async def test_a_key_is_created_on_first_use(vault, org):
    key = await vault.ensure_key(org.id)
    assert key.version == 1
    assert key.is_primary is True
    # The same key is returned rather than a second being minted.
    assert (await vault.ensure_key(org.id)).id == key.id


async def test_the_key_secret_is_sealed_at_rest(vault, org):
    key = await vault.ensure_key(org.id)
    assert key.sealed_secret_key
    assert key.public_key not in key.sealed_secret_key


async def test_rotation_keeps_old_secrets_readable(vault, org):
    """
    The old key is retained deliberately — deleting it would destroy the data
    rather than rotate it.
    """
    await vault.put_secret(org.id, "api/key", "value")
    await vault.rotate_key(org.id)

    assert await vault.read_secret(org.id, "api/key", actor_role="admin") == "value"


async def test_rewrapping_moves_secrets_onto_the_current_key(vault, org):
    await vault.put_secret(org.id, "api/key", "value")
    await vault.rotate_key(org.id)

    stats_before = await vault.stats(org.id)
    assert stats_before["stale_key_versions"] == 1

    assert await vault.rewrap(org.id) == 1

    stats_after = await vault.stats(org.id)
    assert stats_after["stale_key_versions"] == 0
    assert await vault.read_secret(org.id, "api/key", actor_role="admin") == "value"


async def test_a_changed_signing_key_makes_the_vault_unsealable(
    db_session, vault, org, monkeypatch
):
    """
    Reported distinctly, because the remedy — restore the previous key — is not
    what a generic decryption failure would suggest.
    """
    await vault.put_secret(org.id, "api/key", "value")

    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "secret_key", "a-completely-different-key-value")
    reset_key_provider()

    with pytest.raises(VaultSealError):
        await VaultService(db_session).read_secret(
            org.id, "api/key", actor_role="admin"
        )


# ======================================================================
# Access logging
# ======================================================================

async def test_every_read_is_logged_with_its_purpose(db_session, vault, org):
    await vault.put_secret(org.id, "smtp/password", "value", allowed_roles=["notification"])
    await vault.read_secret(
        org.id,
        "smtp/password",
        actor_type="service",
        actor_role="notification",
        purpose="notification:ops-email",
    )

    logs = (
        await db_session.execute(
            select(VaultAccessLog).where(VaultAccessLog.action == "read")
        )
    ).scalars().all()
    assert len(logs) == 1
    assert logs[0].purpose == "notification:ops-email"
    assert logs[0].outcome == "success"


async def test_a_refusal_is_logged_as_prominently_as_a_success(db_session, vault, org):
    """A denied read is the more interesting event."""
    await vault.put_secret(org.id, "prod/root", "jewels")
    with pytest.raises(VaultAccessDenied):
        await vault.read_secret(org.id, "prod/root", actor_role="analyst")

    denied = (
        await db_session.execute(
            select(VaultAccessLog).where(VaultAccessLog.outcome == "denied")
        )
    ).scalars().all()
    assert len(denied) == 1
    assert denied[0].denial_reason


async def test_a_missing_secret_read_is_also_logged(db_session, vault, org):
    with pytest.raises(SecretNotFound):
        await vault.read_secret(org.id, "nope", actor_role="admin")

    logs = (
        await db_session.execute(
            select(VaultAccessLog).where(VaultAccessLog.outcome == "not_found")
        )
    ).scalars().all()
    assert len(logs) == 1


async def test_the_access_log_never_records_the_value(db_session, vault, org):
    await vault.put_secret(org.id, "api/key", "PLAINTEXT-SENTINEL")
    await vault.read_secret(org.id, "api/key", actor_role="admin")

    logs = (await db_session.execute(select(VaultAccessLog))).scalars().all()
    assert "PLAINTEXT-SENTINEL" not in str([repr(log) for log in logs])


# ======================================================================
# Protected documents
# ======================================================================

async def test_a_document_round_trips_through_its_recovery_id(vault, org):
    content = b"name,salary\nalice,100000\n"
    result = await vault.protect_document(org.id, "payroll.csv", content)

    recovered, document = await vault.recover_document(
        org.id, result.recovery_id, actor_role="admin"
    )
    assert recovered == content
    assert document.recovered_count == 1


async def test_only_the_recovery_id_digest_is_stored(db_session, vault, org):
    """
    A recovery id travels in tickets and URLs; storing it would make it a
    standing credential.
    """
    result = await vault.protect_document(org.id, "doc.txt", b"content")
    stored = (await db_session.execute(select(ProtectedDocument))).scalar_one()

    assert normalize_recovery_id(result.recovery_id) not in stored.recovery_id_hash
    assert stored.recovery_id_hash == hash_recovery_id(result.recovery_id)


async def test_a_wrong_recovery_id_is_refused_without_confirming_anything(vault, org):
    await vault.protect_document(org.id, "doc.txt", b"content")

    with pytest.raises(VaultError) as exc_info:
        await vault.recover_document(org.id, generate_recovery_id(), actor_role="admin")
    # Says nothing about whether that id ever existed.
    assert "No protected document matches" in exc_info.value.message


async def test_a_document_does_not_cross_organizations(db_session, vault, org):
    other = await seed_org(db_session, "Globex", "globex")
    result = await vault.protect_document(org.id, "doc.txt", b"content")

    with pytest.raises(VaultError):
        await vault.recover_document(other.id, result.recovery_id, actor_role="admin")


async def test_a_tampered_document_fails_its_integrity_check(db_session, vault, org):
    result = await vault.protect_document(org.id, "doc.txt", b"content")
    stored = (await db_session.execute(select(ProtectedDocument))).scalar_one()
    stored.document_hash = "0" * 64
    await db_session.flush()

    with pytest.raises(VaultError) as exc_info:
        await vault.recover_document(org.id, result.recovery_id, actor_role="admin")
    assert exc_info.value.code == "VAULT_INTEGRITY_FAILED"


async def test_an_empty_document_is_refused(vault, org):
    with pytest.raises(VaultError):
        await vault.protect_document(org.id, "empty.txt", b"")


# ======================================================================
# Agent
# ======================================================================

async def _audit(payload: dict):
    agent = SecureVaultAgent()
    task = AgentTask(agent_type="secure_vault", payload=payload)
    return [finding async for finding in agent.execute(task)]


async def test_overdue_rotation_is_reported():
    findings = await _audit(
        {
            "secrets": [
                {
                    "name": "api/key",
                    "is_overdue_for_rotation": True,
                    "last_rotated_at": "2024-01-01T00:00:00+00:00",
                    "access_count": 12,
                    "is_active": True,
                    "allowed_roles": ["admin"],
                }
            ]
        }
    )
    rotation = [f for f in findings if "rotation age" in f.title]
    assert len(rotation) == 1
    assert rotation[0].severity == "medium"


async def test_a_heavily_used_stale_credential_is_higher_severity():
    """More depends on it, so its compromise reaches further."""
    findings = await _audit(
        {
            "secrets": [
                {
                    "name": "api/key",
                    "is_overdue_for_rotation": True,
                    "access_count": 5_000,
                    "is_active": True,
                    "allowed_roles": ["admin"],
                }
            ]
        }
    )
    assert findings[0].severity == "high"


async def test_the_agent_never_reports_a_secret_value():
    findings = await _audit(
        {
            "secrets": [
                {
                    "name": "api/key",
                    "is_overdue_for_rotation": True,
                    "is_active": True,
                    "allowed_roles": ["admin"],
                    # Even if a caller wrongly passed one, it must not surface.
                    "value": "PLAINTEXT-SENTINEL",
                }
            ]
        }
    )
    assert "PLAINTEXT-SENTINEL" not in str([f.raw_data for f in findings])
    assert "PLAINTEXT-SENTINEL" not in str([f.description for f in findings])


async def test_an_incomplete_rotation_is_reported():
    """
    The state a rotation is most often left in, because everything keeps
    working.
    """
    findings = await _audit(
        {"secrets": [], "stats": {"stale_key_versions": 4, "key_version": 2}}
    )
    stale = [f for f in findings if "retired vault key" in f.title]
    assert len(stale) == 1
    assert stale[0].finding_type == "quantum_risk"


async def test_secrets_without_an_allowlist_are_reported():
    findings = await _audit(
        {"secrets": [{"name": "api/key", "is_active": True, "allowed_roles": []}]}
    )
    unrestricted = [f for f in findings if "no role allowlist" in f.title]
    assert len(unrestricted) == 1
    assert unrestricted[0].severity == "low"


async def test_denied_accesses_are_surfaced():
    findings = await _audit({"secrets": [], "denied_recent": 12})
    denied = [f for f in findings if "refused" in f.title]
    assert len(denied) == 1


async def test_a_healthy_vault_produces_nothing():
    findings = await _audit(
        {
            "secrets": [
                {
                    "name": "api/key",
                    "is_active": True,
                    "is_overdue_for_rotation": False,
                    "allowed_roles": ["admin"],
                }
            ],
            "stats": {"stale_key_versions": 0, "pqc_available": True},
            "denied_recent": 0,
        }
    )
    assert findings == []


async def test_health_states_that_it_handles_no_plaintext():
    health = await SecureVaultAgent().health_check()
    assert health["healthy"] is True
    assert health["handles_plaintext"] is False
    assert health["reads_host"] is False
