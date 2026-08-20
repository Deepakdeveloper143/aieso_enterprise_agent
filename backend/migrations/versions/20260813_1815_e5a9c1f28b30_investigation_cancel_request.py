"""durable investigation cancellation request

Revision ID: e5a9c1f28b30
Revises: d4e8b2c76a19
Created: 2026-08-13 18:15:00.000000

The scheduler running an investigation is an object in one process. A cancel
request that lands on a different instance behind a load balancer can reach
that object no other way, so it is recorded on the row and the owning instance
picks it up at its next task boundary.

Before this, cancelling worked only when the request happened to hit the server
holding the run — which is to say, unreliably.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'e5a9c1f28b30'
down_revision: Union[str, None] = 'd4e8b2c76a19'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        # server_default so existing rows get False rather than NULL. A
        # nullable flag would make "not requested" and "unknown" the same
        # value, and the run loop would have to guess which.
        batch_op.add_column(
            sa.Column(
                'cancel_requested',
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
        batch_op.add_column(
            sa.Column('cancel_requested_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.create_index(
            batch_op.f('ix_investigations_cancel_requested'),
            ['cancel_requested'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_investigations_cancel_requested'))
        batch_op.drop_column('cancel_requested_at')
        batch_op.drop_column('cancel_requested')
