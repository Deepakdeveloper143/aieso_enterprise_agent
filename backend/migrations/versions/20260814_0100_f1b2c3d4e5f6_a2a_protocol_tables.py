"""a2a protocol task tables

Revision ID: f1b2c3d4e5f6
Revises: e5a9c1f28b30
Created: 2026-08-14 01:00:00.000000

Two tables for the A2A (Agent-to-Agent) protocol layer.

`a2a_tasks` records one agent-to-agent task, keyed on the envelope's own
task_id so the message and its row share one identity. `a2a_task_events`
appends the lifecycle — created → dispatched → accepted → running →
completed/failed — so a chain (Supervisor → Security → Vulnerability → Threat
Intel → Verification) is reconstructable by correlation_id after the fact, and
an audit can answer which agent asked which agent to do what.

Additive: no existing table is touched.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

import app.models.types

revision: str = 'f1b2c3d4e5f6'
down_revision: Union[str, None] = 'e5a9c1f28b30'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _timestamps() -> list[sa.Column]:
    return [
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
    ]


def upgrade() -> None:
    op.create_table(
        'a2a_tasks',
        sa.Column('task_id', sa.String(length=64), nullable=False),
        sa.Column('correlation_id', sa.String(length=64), nullable=False),
        sa.Column('parent_task_id', sa.String(length=64), nullable=True),
        sa.Column('organization_id', sa.Uuid(), nullable=True),
        sa.Column('sender_agent', sa.String(length=60), nullable=False),
        sa.Column('recipient_agent', sa.String(length=60), nullable=False),
        sa.Column('task_type', sa.String(length=80), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('requested_capabilities', app.models.types.JSONBType, nullable=True),
        sa.Column('priority', sa.Integer(), nullable=False),
        sa.Column('findings_count', sa.Integer(), nullable=False),
        sa.Column('error_code', sa.String(length=60), nullable=True),
        sa.Column('error_message', sa.String(length=1000), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(
            ['organization_id'], ['organizations.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('task_id'),
    )
    with op.batch_alter_table('a2a_tasks', schema=None) as batch_op:
        batch_op.create_index(
            'ix_a2a_tasks_corr_created', ['correlation_id', 'created_at'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_a2a_tasks_correlation_id'), ['correlation_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_a2a_tasks_parent_task_id'), ['parent_task_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_a2a_tasks_organization_id'), ['organization_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_a2a_tasks_sender_agent'), ['sender_agent'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_a2a_tasks_recipient_agent'), ['recipient_agent'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_a2a_tasks_status'), ['status'], unique=False
        )

    op.create_table(
        'a2a_task_events',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('a2a_task_id', sa.String(length=64), nullable=False),
        sa.Column('correlation_id', sa.String(length=64), nullable=False),
        sa.Column('event', sa.String(length=30), nullable=False),
        sa.Column('detail', sa.String(length=500), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(
            ['a2a_task_id'], ['a2a_tasks.task_id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('a2a_task_events', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_a2a_task_events_a2a_task_id'), ['a2a_task_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_a2a_task_events_correlation_id'),
            ['correlation_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('a2a_task_events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_a2a_task_events_correlation_id'))
        batch_op.drop_index(batch_op.f('ix_a2a_task_events_a2a_task_id'))
    op.drop_table('a2a_task_events')

    with op.batch_alter_table('a2a_tasks', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_a2a_tasks_status'))
        batch_op.drop_index(batch_op.f('ix_a2a_tasks_recipient_agent'))
        batch_op.drop_index(batch_op.f('ix_a2a_tasks_sender_agent'))
        batch_op.drop_index(batch_op.f('ix_a2a_tasks_organization_id'))
        batch_op.drop_index(batch_op.f('ix_a2a_tasks_parent_task_id'))
        batch_op.drop_index(batch_op.f('ix_a2a_tasks_correlation_id'))
        batch_op.drop_index('ix_a2a_tasks_corr_created')
    op.drop_table('a2a_tasks')
