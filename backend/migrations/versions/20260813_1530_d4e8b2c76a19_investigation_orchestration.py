"""multi-agent investigation orchestration

Revision ID: d4e8b2c76a19
Revises: c3f7a91d4e28
Created: 2026-08-13 15:30:00.000000

Three tables for the orchestration layer.

`investigations` is the parent: one multi-agent run against one incident.
`investigation_tasks` is one row per agent invocation, because a run where
three agents succeeded and one timed out is a different thing from one where
everything worked, and a single status on the parent would have to pick a
story. `investigation_transitions` appends every stage change, so how a run
reached its current stage — and how long each step took — survives a restart.

Persisted rather than held in memory because agents run for minutes. An
orchestration that lived only in the process would lose its record of what had
already been examined on every deploy, leaving an operator unable to tell a
half-finished incident response from one that never started.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# The models use portable TypeDecorators (UUID/JSONB on PostgreSQL, CHAR/JSON
# elsewhere). Autogenerate emits them by their qualified name, so the module
# has to be importable from every migration.
import app.models.types

revision: str = 'd4e8b2c76a19'
down_revision: Union[str, None] = 'c3f7a91d4e28'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _timestamps() -> list[sa.Column]:
    # CURRENT_TIMESTAMP rather than now(): the latter is PostgreSQL-only and
    # breaks every SQLite deployment, including the test database.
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
        'investigations',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('investigation_type', sa.String(length=60), nullable=False),
        sa.Column('stage', sa.String(length=30), nullable=False),
        sa.Column('title', sa.String(length=300), nullable=False),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('device_id', sa.Uuid(), nullable=True),
        sa.Column('scan_id', sa.Uuid(), nullable=True),
        sa.Column('plan', app.models.types.JSONBType, nullable=False),
        sa.Column('parameters', app.models.types.JSONBType, nullable=False),
        sa.Column('findings_total', sa.Integer(), nullable=False),
        sa.Column('findings_persisted', sa.Integer(), nullable=False),
        sa.Column('approvals_raised', sa.Integer(), nullable=False),
        sa.Column('highest_severity', sa.String(length=20), nullable=True),
        sa.Column('risk_score', sa.Float(), nullable=False),
        sa.Column('correlation_count', sa.Integer(), nullable=False),
        sa.Column('explanation', sa.Text(), nullable=True),
        sa.Column('explanation_ai_generated', sa.Boolean(), nullable=False),
        sa.Column('recommendations', app.models.types.JSONBType, nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('duration_ms', sa.Integer(), nullable=False),
        sa.Column('error', sa.String(length=1000), nullable=True),
        sa.Column('cancelled_reason', sa.String(length=500), nullable=True),
        sa.Column('escalation_reason', sa.String(length=500), nullable=True),
        sa.Column('initiated_by', sa.Uuid(), nullable=True),
        sa.Column('correlation_id', sa.String(length=128), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(
            ['organization_id'], ['organizations.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['initiated_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.create_index(
            'ix_investigations_org_stage', ['organization_id', 'stage'], unique=False
        )
        batch_op.create_index(
            'ix_investigations_org_created', ['organization_id', 'created_at'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_investigations_organization_id'),
            ['organization_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_investigations_investigation_type'),
            ['investigation_type'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_investigations_stage'), ['stage'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_investigations_device_id'), ['device_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_investigations_correlation_id'),
            ['correlation_id'],
            unique=False,
        )

    op.create_table(
        'investigation_tasks',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('investigation_id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('task_key', sa.String(length=60), nullable=False),
        sa.Column('agent_type', sa.String(length=60), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('depends_on', app.models.types.JSONBType, nullable=True),
        sa.Column('optional', sa.Boolean(), nullable=False),
        sa.Column('attempt', sa.Integer(), nullable=False),
        sa.Column('max_attempts', sa.Integer(), nullable=False),
        sa.Column('timeout_seconds', sa.Integer(), nullable=False),
        sa.Column('findings_count', sa.Integer(), nullable=False),
        sa.Column('severity_counts', app.models.types.JSONBType, nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('duration_ms', sa.Integer(), nullable=False),
        sa.Column('error', sa.String(length=1000), nullable=True),
        sa.Column('skip_reason', sa.String(length=500), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(
            ['investigation_id'], ['investigations.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['organization_id'], ['organizations.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('investigation_tasks', schema=None) as batch_op:
        batch_op.create_index(
            'ix_investigation_tasks_inv_status',
            ['investigation_id', 'status'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_investigation_tasks_investigation_id'),
            ['investigation_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_investigation_tasks_organization_id'),
            ['organization_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_investigation_tasks_agent_type'), ['agent_type'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_investigation_tasks_status'), ['status'], unique=False
        )

    op.create_table(
        'investigation_transitions',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('investigation_id', sa.Uuid(), nullable=False),
        sa.Column('from_stage', sa.String(length=30), nullable=True),
        sa.Column('to_stage', sa.String(length=30), nullable=False),
        sa.Column('note', sa.String(length=500), nullable=True),
        sa.Column('actor_id', sa.Uuid(), nullable=True),
        sa.Column('duration_ms', sa.Integer(), nullable=False),
        *_timestamps(),
        sa.ForeignKeyConstraint(
            ['investigation_id'], ['investigations.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(['actor_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('investigation_transitions', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_investigation_transitions_investigation_id'),
            ['investigation_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('investigation_transitions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_investigation_transitions_investigation_id'))
    op.drop_table('investigation_transitions')

    with op.batch_alter_table('investigation_tasks', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_investigation_tasks_status'))
        batch_op.drop_index(batch_op.f('ix_investigation_tasks_agent_type'))
        batch_op.drop_index(batch_op.f('ix_investigation_tasks_organization_id'))
        batch_op.drop_index(batch_op.f('ix_investigation_tasks_investigation_id'))
        batch_op.drop_index('ix_investigation_tasks_inv_status')
    op.drop_table('investigation_tasks')

    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_investigations_correlation_id'))
        batch_op.drop_index(batch_op.f('ix_investigations_device_id'))
        batch_op.drop_index(batch_op.f('ix_investigations_stage'))
        batch_op.drop_index(batch_op.f('ix_investigations_investigation_type'))
        batch_op.drop_index(batch_op.f('ix_investigations_organization_id'))
        batch_op.drop_index('ix_investigations_org_created')
        batch_op.drop_index('ix_investigations_org_stage')
    op.drop_table('investigations')
