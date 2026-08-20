"""remove the plugin agent

Revision ID: c9e5a1b3d7f2
Revises: b8d4f0a2c6e5
Created: 2026-08-19 16:00:00.000000

The Plugin Agent and its management surface have been removed from AI-ESO. This
migration drops the four plugin tables it owned. The downgrade recreates them
(matching the original create statements) so the migration is fully reversible,
but the application no longer defines the models — a downgrade restores the
schema, not the feature.

Drop order respects foreign keys: plugin_packages and plugin_installations
reference plugins/organizations, so they go first.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

import app.models.types

revision: str = 'c9e5a1b3d7f2'
down_revision: Union[str, None] = 'b8d4f0a2c6e5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_table('plugin_packages')
    op.drop_table('plugin_publishers')
    op.drop_table('plugin_installations')
    op.drop_table('plugins')


def downgrade() -> None:
    op.create_table(
        'plugins',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('display_name', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('version', sa.String(length=50), nullable=False),
        sa.Column('author', sa.String(length=255), nullable=True),
        sa.Column('category', sa.String(length=100), nullable=False),
        sa.Column('icon_url', sa.String(length=512), nullable=True),
        sa.Column('homepage_url', sa.String(length=512), nullable=True),
        sa.Column('is_verified', sa.Boolean(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('install_count', sa.Integer(), nullable=False),
        sa.Column('rating', sa.Float(), nullable=False),
        sa.Column('config_schema', app.models.types.JSONBType, nullable=True),
        sa.Column('permissions_required', app.models.types.JSONBType, nullable=True),
        sa.Column('agent_type', sa.String(length=100), nullable=True),
        sa.Column('entry_point', sa.String(length=512), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('plugins', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_plugins_category'), ['category'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugins_name'), ['name'], unique=True)

    op.create_table(
        'plugin_installations',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('plugin_id', sa.Uuid(), nullable=False),
        sa.Column('installed_by', sa.Uuid(), nullable=True),
        sa.Column('is_enabled', sa.Boolean(), nullable=False),
        sa.Column('config', app.models.types.JSONBType, nullable=True),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.ForeignKeyConstraint(['installed_by'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['plugin_id'], ['plugins.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('plugin_installations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_plugin_installations_organization_id'), ['organization_id'], unique=False)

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
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['trusted_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('organization_id', 'fingerprint', name='uq_plugin_publisher_fingerprint'),
    )
    with op.batch_alter_table('plugin_publishers', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_plugin_publishers_fingerprint'), ['fingerprint'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugin_publishers_is_active'), ['is_active'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugin_publishers_organization_id'), ['organization_id'], unique=False)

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
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['installed_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('organization_id', 'name', name='uq_plugin_package_name'),
    )
    with op.batch_alter_table('plugin_packages', schema=None) as batch_op:
        batch_op.create_index('ix_plugin_packages_org_enabled', ['organization_id', 'is_enabled'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugin_packages_fingerprint'), ['fingerprint'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugin_packages_is_enabled'), ['is_enabled'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugin_packages_is_verified'), ['is_verified'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugin_packages_name'), ['name'], unique=False)
        batch_op.create_index(batch_op.f('ix_plugin_packages_organization_id'), ['organization_id'], unique=False)
