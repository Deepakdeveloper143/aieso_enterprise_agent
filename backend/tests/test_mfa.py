from __future__ import annotations

import time
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from app.core.mfa import (
    EncryptedSecret,
    current_step,
    decrypt_secret,
    encrypt_secret,
    generate_backup_codes,
    generate_totp,
    generate_totp_secret,
    hash_backup_code,
    provisioning_uri,
    verify_backup_code,
    verify_totp,
)
from app.exceptions import (
    InvalidMFACodeError,
    MFAError,
    MFANotEnrolledError,
)
from app.services.mfa_service import MFAService
from tests.factories import seed_org, seed_user

# The suite needs a real signing key: MFA secrets are encrypted with a key
# derived from it, and the placeholder is refused at startup.
_TEST_SECRET_KEY = "test-secret-key-that-is-long-enough-for-production-checks"


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "secret_key", _TEST_SECRET_KEY)
    monkeypatch.setattr(settings, "mfa_enabled", True)
    return settings


@pytest.fixture
async def account(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    user = await seed_user(db_session, org, "analyst@acme.test", "analyst")
    return org, user


# ----------------------------------------------------------------------
# TOTP
# ----------------------------------------------------------------------

def test_a_generated_secret_is_base32_and_full_length():
    secret = generate_totp_secret()
    assert len(secret) == 32
    assert set(secret) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def test_a_freshly_generated_code_verifies():
    secret = generate_totp_secret()
    result = verify_totp(secret, generate_totp(secret))
    assert result.valid is True
    assert result.step == current_step(30)


def test_a_used_code_cannot_be_replayed_within_its_window():
    """
    A TOTP code stays valid for its whole window, so without replay rejection
    an attacker who observes one can reuse it — over the shoulder, or through
    a phishing proxy.
    """
    secret = generate_totp_secret()
    code = generate_totp(secret)
    first = verify_totp(secret, code)

    assert first.valid is True
    assert verify_totp(secret, code, last_used_step=first.step).valid is False


def test_clock_drift_is_tolerated_within_the_configured_window():
    secret = generate_totp_secret()
    now = time.time()
    previous_window = generate_totp(secret, at=now - 30)

    assert verify_totp(secret, previous_window, at=now).valid is True
    # Two windows back is outside the default one-step allowance.
    assert verify_totp(secret, generate_totp(secret, at=now - 90), at=now).valid is False


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", "12 34 56"])
def test_malformed_codes_are_refused_without_raising(code):
    assert verify_totp(generate_totp_secret(), code).valid is False


def test_a_secret_transcribed_with_spaces_still_decodes():
    """Authenticator secrets get typed by hand; rejecting formatting is a support ticket."""
    secret = generate_totp_secret()
    spaced = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    assert generate_totp(spaced.lower()) == generate_totp(secret)


def test_a_wrong_secret_does_not_verify():
    assert verify_totp(generate_totp_secret(), generate_totp(generate_totp_secret())).valid is False


def test_provisioning_uri_percent_encodes_every_component():
    """
    An account name is an email and an issuer is operator-configured; either
    can contain characters that would otherwise terminate the query string.
    """
    secret = generate_totp_secret()
    uri = provisioning_uri(secret, "deepak+test@example.com", issuer="AI ESO/Prod")
    parsed = urlparse(uri)
    params = parse_qs(parsed.query)

    assert parsed.scheme == "otpauth"
    assert params["secret"] == [secret]
    assert params["issuer"] == ["AI ESO/Prod"]
    assert "deepak+test@example.com" in unquote(parsed.path)


# ----------------------------------------------------------------------
# Secret protection
# ----------------------------------------------------------------------

def test_a_stored_secret_round_trips():
    secret = generate_totp_secret()
    assert decrypt_secret(encrypt_secret(secret)) == secret


def test_the_ciphertext_does_not_contain_the_secret():
    """
    A database dump that yields TOTP secrets defeats the second factor
    entirely — and the password hashes in the same dump are already assumed
    compromised in that scenario.
    """
    secret = generate_totp_secret()
    stored = encrypt_secret(secret)
    assert secret not in stored.ciphertext
    assert secret not in stored.nonce


def test_each_encryption_uses_a_fresh_nonce():
    secret = generate_totp_secret()
    first, second = encrypt_secret(secret), encrypt_secret(secret)
    assert first.nonce != second.nonce
    assert first.ciphertext != second.ciphertext


def test_a_tampered_ciphertext_is_rejected():
    stored = encrypt_secret(generate_totp_secret())
    corrupted = EncryptedSecret(
        ciphertext="A" + stored.ciphertext[1:],
        nonce=stored.nonce,
        key_version=stored.key_version,
    )
    with pytest.raises(InvalidMFACodeError):
        decrypt_secret(corrupted)


def test_a_changed_signing_key_makes_secrets_undecryptable(monkeypatch):
    from app.config import get_settings

    stored = encrypt_secret(generate_totp_secret())
    monkeypatch.setattr(get_settings(), "secret_key", "a-completely-different-key-value")

    with pytest.raises(InvalidMFACodeError):
        decrypt_secret(stored)


# ----------------------------------------------------------------------
# Backup codes
# ----------------------------------------------------------------------

def test_backup_codes_are_distinct_and_formatted_for_transcription():
    codes = generate_backup_codes(10)
    assert len(set(codes)) == 10
    assert all("-" in code and len(code) == 9 for code in codes)


def test_a_backup_code_verifies_regardless_of_how_it_was_typed():
    code = generate_backup_codes(1)[0]
    digest = hash_backup_code(code)

    assert verify_backup_code(code, digest) is True
    assert verify_backup_code(code.lower().replace("-", " "), digest) is True
    assert verify_backup_code(generate_backup_codes(1)[0], digest) is False


def test_a_backup_code_hash_does_not_contain_the_code():
    code = generate_backup_codes(1)[0]
    assert code.replace("-", "") not in hash_backup_code(code)


# ----------------------------------------------------------------------
# Enrolment
# ----------------------------------------------------------------------

async def test_enrolment_requires_proof_before_the_factor_counts(db_session, account):
    """
    A secret generated but not proven must not satisfy an MFA requirement, or
    a failed enrolment would lock the account out of its own recovery.
    """
    org, user = account
    service = MFAService(db_session)

    await service.begin_enrollment(user)
    status = await service.status(user)

    assert status.enrolled is True
    assert status.confirmed is False
    assert user.is_mfa_enabled is False


async def test_confirming_enrolment_activates_it_and_issues_backup_codes(
    db_session, account
):
    org, user = account
    service = MFAService(db_session)

    challenge = await service.begin_enrollment(user)
    codes = await service.confirm_enrollment(user, generate_totp(challenge.secret))

    assert len(codes) == 10
    status = await service.status(user)
    assert status.confirmed is True
    assert status.backup_codes_remaining == 10
    assert user.is_mfa_enabled is True


async def test_confirming_with_a_wrong_code_fails(db_session, account):
    org, user = account
    service = MFAService(db_session)
    await service.begin_enrollment(user)

    with pytest.raises(InvalidMFACodeError):
        await service.confirm_enrollment(user, "000000")


async def test_re_enrolling_over_a_confirmed_credential_is_refused(db_session, account):
    """
    Otherwise enrolment becomes a way around the disable flow, which exists
    precisely to require proving the current factor.
    """
    org, user = account
    service = MFAService(db_session)
    challenge = await service.begin_enrollment(user)
    await service.confirm_enrollment(user, generate_totp(challenge.secret))

    with pytest.raises(MFAError, match="already has multi-factor"):
        await service.begin_enrollment(user)


async def test_an_abandoned_enrolment_can_be_restarted(db_session, account):
    org, user = account
    service = MFAService(db_session)

    first = await service.begin_enrollment(user)
    second = await service.begin_enrollment(user)

    assert first.secret != second.secret
    await service.confirm_enrollment(user, generate_totp(second.secret))
    assert (await service.status(user)).confirmed is True


# ----------------------------------------------------------------------
# Verification
# ----------------------------------------------------------------------

async def _enrolled(db_session, user) -> tuple[MFAService, str, list[str]]:
    service = MFAService(db_session)
    challenge = await service.begin_enrollment(user)
    codes = await service.confirm_enrollment(user, generate_totp(challenge.secret))
    return service, challenge.secret, codes


async def test_verification_accepts_a_current_code(db_session, account):
    org, user = account
    service, secret, _ = await _enrolled(db_session, user)

    # A step ahead, because confirmation already consumed the current one.
    code = generate_totp(secret, at=time.time() + 30)
    assert await service.verify(user, code) is True


async def test_verification_rejects_a_replayed_code(db_session, account):
    org, user = account
    service, secret, _ = await _enrolled(db_session, user)

    code = generate_totp(secret, at=time.time() + 30)
    assert await service.verify(user, code) is True
    assert await service.verify(user, code) is False


async def test_an_unenrolled_account_cannot_verify(db_session, account):
    org, user = account
    with pytest.raises(MFANotEnrolledError):
        await MFAService(db_session).verify(user, "123456")


async def test_a_backup_code_works_once(db_session, account):
    org, user = account
    service, _, codes = await _enrolled(db_session, user)

    assert await service.verify(user, codes[0]) is True
    assert await service.verify(user, codes[0]) is False
    assert (await service.status(user)).backup_codes_remaining == 9


async def test_a_mistyped_totp_does_not_burn_a_backup_code(db_session, account):
    """
    Checking backup codes first would consume one every time a user simply
    mistyped their authenticator code.
    """
    org, user = account
    service, _, _ = await _enrolled(db_session, user)

    assert await service.verify(user, "000000") is False
    assert (await service.status(user)).backup_codes_remaining == 10


async def test_repeated_failures_lock_the_credential(db_session, account):
    """
    Verification is cheap for an attacker who already has the password, so a
    six-digit code needs its own attempt limit.
    """
    org, user = account
    service, _, _ = await _enrolled(db_session, user)

    for _ in range(5):
        await service.verify(user, "000000")

    with pytest.raises(MFAError, match="Too many incorrect"):
        await service.verify(user, "000000")


async def test_regenerating_backup_codes_invalidates_the_previous_set(
    db_session, account
):
    org, user = account
    service, secret, original = await _enrolled(db_session, user)

    fresh = await service.regenerate_backup_codes(
        user, generate_totp(secret, at=time.time() + 30)
    )

    assert set(fresh).isdisjoint(original)
    assert await service.verify(user, original[0]) is False
    assert await service.verify(user, fresh[0]) is True


# ----------------------------------------------------------------------
# Disabling and reset
# ----------------------------------------------------------------------

async def test_disabling_requires_proving_the_current_factor(db_session, account):
    """
    Without this, a stolen session strips the second factor — leaving MFA
    protecting only the login it had already passed.
    """
    org, user = account
    service, secret, _ = await _enrolled(db_session, user)

    with pytest.raises(InvalidMFACodeError):
        await service.disable(user, "000000")
    assert (await service.status(user)).confirmed is True

    await service.disable(user, generate_totp(secret, at=time.time() + 30))
    assert (await service.status(user)).enrolled is False
    assert user.is_mfa_enabled is False


async def test_an_administrative_reset_clears_enrolment(db_session, account):
    org, user = account
    admin = await seed_user(db_session, org, "admin@acme.test", "admin")
    service, _, _ = await _enrolled(db_session, user)

    await service.admin_reset(user, admin)

    assert (await service.status(user)).enrolled is False
    assert user.is_mfa_enabled is False


# ----------------------------------------------------------------------
# Requirement policy
# ----------------------------------------------------------------------

def test_mfa_is_required_only_for_configured_roles(db_session, monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(
        settings, "mfa_required_roles_raw", "admin,soc_manager,super_admin"
    )
    service = MFAService(db_session)

    assert service.is_required_for_role("admin") is True
    assert service.is_required_for_role("SOC_MANAGER") is True
    assert service.is_required_for_role("readonly") is False


def test_disabling_mfa_globally_removes_every_requirement(db_session, monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "mfa_required_roles_raw", "admin")
    monkeypatch.setattr(settings, "mfa_enabled", False)

    assert MFAService(db_session).is_required_for_role("admin") is False
