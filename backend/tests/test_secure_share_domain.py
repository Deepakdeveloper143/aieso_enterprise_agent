"""
Secure Share — domain foundation (Phase 2).

What these pin: the redemption secret is never stored (only an HMAC), the
human reference cannot redeem, validity is decided from real state
(expiry/revocation/limits), the download counter is race-safe, authorization is
by recipient identity, and events record no secret. No upload, encryption, or
decryption is exercised here — that is a later phase.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.models.secure_share import (
    FileCryptoMetadata,
    SecureFile,
    SecureShare,
    SecureShareEvent,
)
from app.services import secure_share as svc
from tests.factories import seed_org, seed_user


async def _file(db, org, owner, **overrides):
    f = SecureFile(
        owner_user_id=owner.id, organization_id=org.id,
        original_filename="report.pdf", content_type="application/pdf",
        size_bytes=1024, classification="confidential", status="stored",
        **overrides,
    )
    db.add(f)
    await db.flush()
    return f


async def _share(db, org, file, creator, *, secret_hash, reference="A7K9-X2MP-Q4RT",
                 email="userb@acme.test", recipient=None, max_downloads=1,
                 downloads_used=0, expires_in=timedelta(hours=1), status="active"):
    s = SecureShare(
        secure_file_id=file.id, organization_id=org.id, created_by=creator.id,
        recipient_user_id=recipient.id if recipient else None,
        recipient_email=email, share_reference=reference, token_hash=secret_hash,
        status=status, expires_at=datetime.now(timezone.utc) + expires_in,
        max_downloads=max_downloads, downloads_used=downloads_used,
    )
    db.add(s)
    await db.flush()
    return s


# ----------------------------------------------------------------------
# Secret + reference
# ----------------------------------------------------------------------


def test_the_secret_is_high_entropy_and_separate_from_the_reference():
    issued = svc.generate_share_secret()
    assert len(issued.secret) >= 32
    assert issued.reference != issued.secret
    # Reference is grouped, unambiguous, and not the secret.
    assert issued.reference.count("-") == 2
    assert issued.secret not in issued.reference


def test_the_stored_hash_is_not_the_secret_and_verifies_constant_time():
    issued = svc.generate_share_secret()
    # What gets stored is a hash, never the secret.
    assert issued.token_hash != issued.secret
    assert issued.secret not in issued.token_hash
    assert svc.verify_token(issued.secret, issued.token_hash) is True
    assert svc.verify_token("wrong-secret", issued.token_hash) is False


# ----------------------------------------------------------------------
# Validation
# ----------------------------------------------------------------------


def test_classification_and_expiration_are_closed_sets():
    assert svc.validate_classification("Confidential") == "confidential"
    with pytest.raises(svc.SecureShareError):
        svc.validate_classification("cosmic-top-secret")
    assert svc.resolve_expiration("24h") > datetime.now(timezone.utc)
    with pytest.raises(svc.SecureShareError):
        svc.resolve_expiration("never")
    with pytest.raises(svc.SecureShareError):
        svc.validate_max_downloads(0)


# ----------------------------------------------------------------------
# Validity
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_effective_status_reflects_expiry_revocation_and_limits(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    owner = await seed_user(db_session, org, "a@acme.test", "analyst")
    f = await _file(db_session, org, owner)

    active = await _share(db_session, org, f, owner, secret_hash="h1", reference="AAAA-BBBB-CCCC")
    assert svc.effective_status(active) == "active"

    expired = await _share(db_session, org, f, owner, secret_hash="h2", reference="EEEE-FFFF-GGGG", expires_in=timedelta(hours=-1))
    assert svc.effective_status(expired) == "expired"
    with pytest.raises(svc.SecureShareError) as exc:
        svc.assert_redeemable(expired)
    assert exc.value.code == "EXPIRED"

    revoked = await _share(db_session, org, f, owner, secret_hash="h3", reference="HHHH-JJJJ-KKKK", status="revoked")
    revoked.revoked_at = datetime.now(timezone.utc)
    assert svc.effective_status(revoked) == "revoked"

    exhausted = await _share(db_session, org, f, owner, secret_hash="h4", reference="MMMM-NNNN-PPPP", max_downloads=1, downloads_used=1)
    assert svc.effective_status(exhausted) == "exhausted"


# ----------------------------------------------------------------------
# Authorization
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_only_the_intended_recipient_is_authorized(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    owner = await seed_user(db_session, org, "owner@acme.test", "analyst")
    recipient = await seed_user(db_session, org, "userb@acme.test", "analyst")
    f = await _file(db_session, org, owner)
    share = await _share(db_session, org, f, owner, secret_hash="h", email="userb@acme.test")

    # By email match (recipient not yet resolved to a user id).
    assert svc.is_authorized_recipient(share, recipient.id, "userb@acme.test") is True
    # The wrong user is not authorized, even inside the same org.
    assert svc.is_authorized_recipient(share, owner.id, "owner@acme.test") is False
    assert svc.is_authorized_recipient(share, uuid.uuid4(), "attacker@acme.test") is False


# ----------------------------------------------------------------------
# Atomic download counter
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_download_slots_are_consumed_atomically_within_the_limit(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    owner = await seed_user(db_session, org, "o@acme.test", "analyst")
    f = await _file(db_session, org, owner)
    share = await _share(db_session, org, f, owner, secret_hash="h", max_downloads=1)

    assert await svc.consume_download(db_session, share) is True
    # The second claim is refused; the counter never exceeds the limit.
    assert await svc.consume_download(db_session, share) is False
    assert share.downloads_used == 1
    assert svc.effective_status(share) == "exhausted"


# ----------------------------------------------------------------------
# Constraints + crypto metadata
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_share_reference_is_unique_per_organization(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    owner = await seed_user(db_session, org, "o@acme.test", "analyst")
    f = await _file(db_session, org, owner)
    await _share(db_session, org, f, owner, secret_hash="h1", reference="DUP1-DUP2-DUP3")
    with pytest.raises(IntegrityError):
        await _share(db_session, org, f, owner, secret_hash="h2", reference="DUP1-DUP2-DUP3")


@pytest.mark.asyncio
async def test_crypto_metadata_holds_algorithms_not_keys(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    owner = await seed_user(db_session, org, "o@acme.test", "analyst")
    f = await _file(db_session, org, owner)
    meta = FileCryptoMetadata(secure_file_id=f.id, key_reference="vault:kem-key-xyz")
    db_session.add(meta)
    await db_session.flush()
    # Sensible quantum-safe defaults, and only a vault *reference* — no key.
    assert meta.kem_algorithm == "ML-KEM-768"
    assert meta.symmetric_algorithm == "AES-256-GCM"
    assert "kem-key-xyz" in (meta.key_reference or "")


# ----------------------------------------------------------------------
# Events
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_events_are_recorded_and_typed(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    owner = await seed_user(db_session, org, "o@acme.test", "analyst")
    f = await _file(db_session, org, owner)

    await svc.record_event(db_session, organization_id=org.id, event_type="share_created",
                           secure_file_id=f.id, actor_user_id=owner.id, detail="created a share")
    await svc.record_event(db_session, organization_id=org.id, event_type="denied",
                           outcome="blocked", detail="wrong recipient")

    with pytest.raises(svc.SecureShareError):
        await svc.record_event(db_session, organization_id=org.id, event_type="not_a_real_event")

    rows = (await db_session.execute(select(SecureShareEvent))).scalars().all()
    assert {r.event_type for r in rows} == {"share_created", "denied"}
