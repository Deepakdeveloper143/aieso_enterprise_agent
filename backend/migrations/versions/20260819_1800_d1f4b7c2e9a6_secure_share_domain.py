"""secure share domain

Revision ID: d1f4b7c2e9a6
Revises: c9e5a1b3d7f2
Created: 2026-08-19 18:00:00.000000

The domain foundation for Quantum-Safe Secure Share: encrypted files, their
non-secret crypto parameters, access grants, and a per-resource event log.
These tables hold metadata and protected references only — never a plaintext
key, a private key, or the raw share secret.

Additive: no existing table is touched.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

import app.models.types

revision: str = 'd1f4b7c2e9a6'
down_revision: Union[str, None] = 'c9e5a1b3d7f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _ts() -> list[sa.Column]:
    return [
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        'secure_files',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('owner_user_id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('storage_reference', sa.String(length=512), nullable=True),
        sa.Column('original_filename', sa.String(length=400), nullable=False),
        sa.Column('content_type', sa.String(length=160), nullable=False),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False),
        sa.Column('classification', sa.String(length=20), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('crypto_algorithm', sa.String(length=60), nullable=True),
        sa.Column('crypto_key_reference', sa.String(length=255), nullable=True),
        sa.Column('crypto_key_version', sa.Integer(), nullable=False),
        *_ts(),
        sa.ForeignKeyConstraint(['owner_user_id'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('secure_files', schema=None) as b:
        b.create_index(b.f('ix_secure_files_owner_user_id'), ['owner_user_id'], unique=False)
        b.create_index(b.f('ix_secure_files_organization_id'), ['organization_id'], unique=False)
        b.create_index(b.f('ix_secure_files_status'), ['status'], unique=False)

    op.create_table(
        'file_crypto_metadata',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('secure_file_id', sa.Uuid(), nullable=False),
        sa.Column('kem_algorithm', sa.String(length=40), nullable=False),
        sa.Column('kdf_algorithm', sa.String(length=40), nullable=False),
        sa.Column('symmetric_algorithm', sa.String(length=40), nullable=False),
        sa.Column('signature_algorithm', sa.String(length=40), nullable=True),
        sa.Column('crypto_version', sa.Integer(), nullable=False),
        sa.Column('key_reference', sa.String(length=255), nullable=True),
        sa.Column('envelope_metadata', app.models.types.JSONBType, nullable=True),
        sa.Column('signature_present', sa.Boolean(), nullable=False),
        *_ts(),
        sa.ForeignKeyConstraint(['secure_file_id'], ['secure_files.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('secure_file_id', name='uq_file_crypto_metadata_file'),
    )
    with op.batch_alter_table('file_crypto_metadata', schema=None) as b:
        b.create_index(b.f('ix_file_crypto_metadata_secure_file_id'), ['secure_file_id'], unique=False)

    op.create_table(
        'secure_shares',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('secure_file_id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('created_by', sa.Uuid(), nullable=False),
        sa.Column('recipient_user_id', sa.Uuid(), nullable=True),
        sa.Column('recipient_email', sa.String(length=320), nullable=False),
        sa.Column('share_reference', sa.String(length=40), nullable=False),
        sa.Column('token_hash', sa.String(length=128), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('max_downloads', sa.Integer(), nullable=False),
        sa.Column('downloads_used', sa.Integer(), nullable=False),
        sa.Column('failed_attempts', sa.Integer(), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_by', sa.Uuid(), nullable=True),
        sa.Column('revoked_reason', sa.String(length=500), nullable=True),
        sa.Column('correlation_id', sa.String(length=128), nullable=True),
        *_ts(),
        sa.ForeignKeyConstraint(['secure_file_id'], ['secure_files.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['recipient_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['revoked_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('organization_id', 'share_reference', name='uq_secure_share_reference'),
    )
    with op.batch_alter_table('secure_shares', schema=None) as b:
        b.create_index(b.f('ix_secure_shares_secure_file_id'), ['secure_file_id'], unique=False)
        b.create_index(b.f('ix_secure_shares_organization_id'), ['organization_id'], unique=False)
        b.create_index(b.f('ix_secure_shares_created_by'), ['created_by'], unique=False)
        b.create_index(b.f('ix_secure_shares_recipient_user_id'), ['recipient_user_id'], unique=False)
        b.create_index(b.f('ix_secure_shares_token_hash'), ['token_hash'], unique=False)
        b.create_index(b.f('ix_secure_shares_status'), ['status'], unique=False)
        b.create_index(b.f('ix_secure_shares_expires_at'), ['expires_at'], unique=False)
        b.create_index('ix_secure_shares_recipient_status', ['recipient_user_id', 'status'], unique=False)

    op.create_table(
        'secure_share_events',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('secure_file_id', sa.Uuid(), nullable=True),
        sa.Column('secure_share_id', sa.Uuid(), nullable=True),
        sa.Column('actor_user_id', sa.Uuid(), nullable=True),
        sa.Column('event_type', sa.String(length=40), nullable=False),
        sa.Column('outcome', sa.String(length=20), nullable=False),
        sa.Column('detail', sa.Text(), nullable=True),
        sa.Column('correlation_id', sa.String(length=128), nullable=True),
        *_ts(),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['secure_file_id'], ['secure_files.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['secure_share_id'], ['secure_shares.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['actor_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('secure_share_events', schema=None) as b:
        b.create_index(b.f('ix_secure_share_events_organization_id'), ['organization_id'], unique=False)
        b.create_index(b.f('ix_secure_share_events_secure_file_id'), ['secure_file_id'], unique=False)
        b.create_index(b.f('ix_secure_share_events_secure_share_id'), ['secure_share_id'], unique=False)
        b.create_index(b.f('ix_secure_share_events_event_type'), ['event_type'], unique=False)
        b.create_index(b.f('ix_secure_share_events_correlation_id'), ['correlation_id'], unique=False)


def downgrade() -> None:
    op.drop_table('secure_share_events')
    op.drop_table('secure_shares')
    op.drop_table('file_crypto_metadata')
    op.drop_table('secure_files')
