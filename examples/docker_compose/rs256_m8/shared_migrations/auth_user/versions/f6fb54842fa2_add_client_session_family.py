"""Add auth_client_session.session_family: the session family (S1D)

Additive-only. Each login stores a random family on its session row and in
its tokens' ``sid`` claim; every rotation keeps it. Logout ends the row of
the presented family whatever its current JTI, so a refresh that raced the
logout cannot leave the session live, and another browser's newer login (a
different family) is untouched. Nullable: a row written before the upgrade
has no family, and its tokens carry no ``sid``, so logout falls back to the
JTI match for them until they expire. No index: logout finds the row through
the indexed ``user_id`` (one row per user). Safe to apply while the previous
issuer version is still running; it never reads the column.

Downgrade drops the column; logout then matches by JTI again.

Revision ID: f6fb54842fa2
Revises: 73bdf92a48ec
Create Date: 2026-12-07 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f6fb54842fa2'
down_revision: Union[str, None] = '73bdf92a48ec'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        'auth_client_session',
        sa.Column('session_family', sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column('auth_client_session', 'session_family')
