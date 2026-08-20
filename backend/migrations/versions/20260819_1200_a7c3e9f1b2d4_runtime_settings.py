"""runtime settings store

Revision ID: a7c3e9f1b2d4
Revises: f1b2c3d4e5f6
Created: 2026-08-19 12:00:00.000000

One small, allowlisted key/value table behind the Settings Center's runtime
write path. It holds only the operator-tunable values the settings service
recognizes (currently the AI model, temperature, and max tokens) — never a
secret. Values are wrapped in a JSON object so a scalar of any type round-trips
through the JSONB column.

Additive: no existing table is touched.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

import app.models.types

revision: str = 'a7c3e9f1b2d4'
down_revision: Union[str, None] = 'f1b2c3d4e5f6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'runtime_settings',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('key', sa.String(length=100), nullable=False),
        sa.Column('value', app.models.types.JSONBType, nullable=False),
        sa.Column('updated_by', sa.String(length=255), nullable=True),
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
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('runtime_settings', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_runtime_settings_key'), ['key'], unique=True
        )


def downgrade() -> None:
    with op.batch_alter_table('runtime_settings', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_runtime_settings_key'))
    op.drop_table('runtime_settings')
