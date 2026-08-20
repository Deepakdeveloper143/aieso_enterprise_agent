"""plugin publisher trust and signed package registry

Revision ID: c3f7a91d4e28
Revises: 8b5c540d303d
Created: 2026-08-13 10:42:00.000000

Adds the two tables the plugin REST surface needs.

`plugin_publishers` holds the signing keys one organization has decided to
accept, keyed on fingerprint rather than name — a name is a claim anyone can
make, a fingerprint is what cannot be forged without the private key.

`plugin_packages` stores each signed package verbatim, manifest and signature
together, so verification can be repeated later: after a publisher is revoked,
after an upgrade, or during an investigation. Recording only the verification
*result* would mean the conclusion could never be rechecked, which is exactly
what an audit wants to do.

Both are organization-scoped. Trusting a vendor is a per-tenant judgement, and
a shared trust store would make one customer's decision binding on every other.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# The models use portable TypeDecorators (UUID/JSONB on PostgreSQL, CHAR/JSON
# elsewhere). Autogenerate emits them by their qualified name, so the module
# has to be importable from every migration.
import app.models.types

revision: str = 'c3f7a91d4e28'
down_revision: Union[str, None] = '8b5c540d303d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'plugin_publishers',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('fingerprint', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('public_key', sa.Text(), nullable=False),
        sa.Column('max_permissions', app.models.types.JSONBType, nullable=True),
        sa.Column('notes', sa.String(length=1000), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('trusted_by', sa.Uuid(), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_reason', sa.String(length=500), nullable=True),
        # CURRENT_TIMESTAMP rather than now(): the latter is PostgreSQL-only and
        # breaks every SQLite deployment, including the test database.
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('(CURRENT_TIMESTAMP)'),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('(CURRENT_TIMESTAMP)'),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ['organization_id'], ['organizations.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(['trusted_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'organization_id', 'fingerprint', name='uq_plugin_publisher_fingerprint'
        ),
    )
    with op.batch_alter_table('plugin_publishers', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_plugin_publishers_fingerprint'), ['fingerprint'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_plugin_publishers_is_active'), ['is_active'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_plugin_publishers_organization_id'),
            ['organization_id'],
            unique=False,
        )

    op.create_table(
        'plugin_packages',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('name', sa.String(length=64), nullable=False),
        sa.Column('version', sa.String(length=40), nullable=False),
        sa.Column('display_name', sa.String(length=255), nullable=False),
        sa.Column('author', sa.String(length=255), nullable=False),
        sa.Column('category', sa.String(length=100), nullable=False),
        sa.Column('manifest', app.models.types.JSONBType, nullable=False),
        sa.Column('signature', sa.Text(), nullable=False),
        sa.Column('public_key', sa.Text(), nullable=False),
        sa.Column('algorithm', sa.String(length=40), nullable=False),
        sa.Column('fingerprint', sa.String(length=64), nullable=False),
        sa.Column('manifest_digest', sa.String(length=64), nullable=False),
        sa.Column('is_verified', sa.Boolean(), nullable=False),
        sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('verification_note', sa.String(length=1000), nullable=True),
        sa.Column('granted_permissions', app.models.types.JSONBType, nullable=False),
        sa.Column('granted_vault_secrets', app.models.types.JSONBType, nullable=True),
        sa.Column('granted_hosts', app.models.types.JSONBType, nullable=True),
        sa.Column('is_enabled', sa.Boolean(), nullable=False),
        sa.Column('installed_by', sa.Uuid(), nullable=True),
        sa.Column('disabled_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('disabled_reason', sa.String(length=500), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('(CURRENT_TIMESTAMP)'),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('(CURRENT_TIMESTAMP)'),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ['organization_id'], ['organizations.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(['installed_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('organization_id', 'name', name='uq_plugin_package_name'),
    )
    with op.batch_alter_table('plugin_packages', schema=None) as batch_op:
        batch_op.create_index(
            'ix_plugin_packages_org_enabled',
            ['organization_id', 'is_enabled'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_plugin_packages_fingerprint'), ['fingerprint'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_plugin_packages_is_enabled'), ['is_enabled'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_plugin_packages_is_verified'), ['is_verified'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_plugin_packages_name'), ['name'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_plugin_packages_organization_id'),
            ['organization_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('plugin_packages', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_plugin_packages_organization_id'))
        batch_op.drop_index(batch_op.f('ix_plugin_packages_name'))
        batch_op.drop_index(batch_op.f('ix_plugin_packages_is_verified'))
        batch_op.drop_index(batch_op.f('ix_plugin_packages_is_enabled'))
        batch_op.drop_index(batch_op.f('ix_plugin_packages_fingerprint'))
        batch_op.drop_index('ix_plugin_packages_org_enabled')

    op.drop_table('plugin_packages')

    with op.batch_alter_table('plugin_publishers', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_plugin_publishers_organization_id'))
        batch_op.drop_index(batch_op.f('ix_plugin_publishers_is_active'))
        batch_op.drop_index(batch_op.f('ix_plugin_publishers_fingerprint'))

    op.drop_table('plugin_publishers')
