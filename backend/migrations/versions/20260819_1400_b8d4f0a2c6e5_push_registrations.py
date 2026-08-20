"""push registrations for FCM

Revision ID: b8d4f0a2c6e5
Revises: a7c3e9f1b2d4
Created: 2026-08-19 14:00:00.000000

One row per device registered to receive Firebase Cloud Messaging push alerts.
The token is a routing address, not a secret; the FCM server key that
authorises sending stays in the vault and is referenced by a push channel.

Additive: no existing table is touched.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'b8d4f0a2c6e5'
down_revision: Union[str, None] = 'a7c3e9f1b2d4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'push_registrations',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('user_id', sa.Uuid(), nullable=True),
        sa.Column('token', sa.String(length=512), nullable=False),
        sa.Column('platform', sa.String(length=20), nullable=False),
        sa.Column('label', sa.String(length=120), nullable=True),
        sa.Column('is_enabled', sa.Boolean(), nullable=False),
        sa.Column('last_active_at', sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('organization_id', 'token', name='uq_push_registration_token'),
    )
    with op.batch_alter_table('push_registrations', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_push_registrations_organization_id'), ['organization_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_push_registrations_user_id'), ['user_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_push_registrations_is_enabled'), ['is_enabled'], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table('push_registrations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_push_registrations_is_enabled'))
        batch_op.drop_index(batch_op.f('ix_push_registrations_user_id'))
        batch_op.drop_index(batch_op.f('ix_push_registrations_organization_id'))
    op.drop_table('push_registrations')
