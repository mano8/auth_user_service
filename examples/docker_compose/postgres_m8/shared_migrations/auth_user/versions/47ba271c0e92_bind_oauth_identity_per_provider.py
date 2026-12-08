"""Bind OAuth identities per provider; open the provider column (C4)

Two changes, both on the two tables that carry ``provider``:

1. ``auth_user.provider`` and ``auth_client_session.provider`` stop being the
   closed ``authprovidertype`` enum and become ``VARCHAR(32)``, checked by the
   issuer's provider registry instead. A new provider then needs no
   ``ALTER TYPE`` (PostgreSQL) or enum rebuild (MySQL, MariaDB). The stored
   values do not change: the column keeps the upper-case id the enum stored
   (``PASSWORD``, ``GOOGLE``), and the issuer reads it lower-case. So this is a
   type change with no data rewrite, and an issuer of the previous version
   still reads and writes the two built-in values while it runs.
2. ``UNIQUE(oauth_user_id)`` becomes ``UNIQUE(provider, oauth_user_id)``
   (``uq_user_provider_oauth_user_id``): two providers' subject spaces no
   longer share one namespace, so the same subject under two providers is two
   accounts, never one.

Downgrade restores the enum and the single-column unique. It refuses, with
nothing changed, when a row holds a provider other than ``PASSWORD`` or
``GOOGLE``, or when one ``oauth_user_id`` is held under two providers: neither
fits the old schema, and dropping either would lose an account's binding.

Revision ID: 47ba271c0e92
Revises: 93244e0ecfbf
Create Date: 2026-12-07 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '47ba271c0e92'
down_revision: Union[str, None] = '93244e0ecfbf'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLES = ('auth_user', 'auth_client_session')
_ENUM_NAME = 'authprovidertype'
_ENUM_VALUES = ('PASSWORD', 'GOOGLE')
_NEW_UNIQUE = 'uq_user_provider_oauth_user_id'


def _single_column_unique_name(bind: sa.engine.Connection) -> str:
    """Return the name of the unique constraint on ``auth_user.oauth_user_id``."""
    for constraint in sa.inspect(bind).get_unique_constraints('auth_user'):
        if constraint['column_names'] == ['oauth_user_id']:
            return str(constraint['name'])
    raise RuntimeError('auth_user has no unique constraint on oauth_user_id')


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        for table in _TABLES:
            op.execute(
                f'ALTER TABLE {table} ALTER COLUMN provider TYPE VARCHAR(32) '
                'USING provider::text'
            )
        op.execute(f'DROP TYPE IF EXISTS {_ENUM_NAME}')
    else:
        for table in _TABLES:
            op.alter_column(
                table,
                'provider',
                existing_type=sa.Enum(*_ENUM_VALUES, name=_ENUM_NAME),
                type_=sa.String(length=32),
                existing_nullable=False,
            )
    op.drop_constraint(_single_column_unique_name(bind), 'auth_user', type_='unique')
    op.create_unique_constraint(
        _NEW_UNIQUE, 'auth_user', ['provider', 'oauth_user_id']
    )


def _refuse_rows_the_old_schema_cannot_hold(bind: sa.engine.Connection) -> None:
    allowed = ", ".join(f"'{value}'" for value in _ENUM_VALUES)
    for table in _TABLES:
        count = bind.execute(
            sa.text(f'SELECT COUNT(*) FROM {table} WHERE provider NOT IN ({allowed})')
        ).scalar_one()
        if count:
            raise RuntimeError(
                f'cannot downgrade: {count} {table} row(s) use a provider other '
                'than PASSWORD or GOOGLE; delete or migrate them first'
            )
    shared = bind.execute(
        sa.text(
            'SELECT COUNT(*) FROM (SELECT oauth_user_id FROM auth_user '
            'WHERE oauth_user_id IS NOT NULL GROUP BY oauth_user_id '
            'HAVING COUNT(*) > 1) AS shared_subjects'
        )
    ).scalar_one()
    if shared:
        raise RuntimeError(
            f'cannot downgrade: {shared} oauth_user_id value(s) are bound under '
            'more than one provider'
        )


def downgrade() -> None:
    bind = op.get_bind()
    _refuse_rows_the_old_schema_cannot_hold(bind)
    op.drop_constraint(_NEW_UNIQUE, 'auth_user', type_='unique')
    op.create_unique_constraint(
        'auth_user_oauth_user_id_key', 'auth_user', ['oauth_user_id']
    )
    if bind.dialect.name == 'postgresql':
        values = ", ".join(f"'{value}'" for value in _ENUM_VALUES)
        op.execute(f'CREATE TYPE {_ENUM_NAME} AS ENUM ({values})')
        for table in _TABLES:
            op.execute(
                f'ALTER TABLE {table} ALTER COLUMN provider TYPE {_ENUM_NAME} '
                f'USING provider::{_ENUM_NAME}'
            )
    else:
        for table in _TABLES:
            op.alter_column(
                table,
                'provider',
                existing_type=sa.String(length=32),
                type_=sa.Enum(*_ENUM_VALUES, name=_ENUM_NAME),
                existing_nullable=False,
            )
