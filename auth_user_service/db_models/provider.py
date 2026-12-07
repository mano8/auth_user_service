"""The ``provider`` column: an open set of provider ids (C4).

A provider id is the SDK's :data:`~auth_sdk_m8.schemas.base.ProviderId`
(``password``, ``google``, later ``github``, ``microsoft``…). The column used to
be the closed ``authprovidertype`` enum, so a new provider needed an
``ALTER TYPE`` (PostgreSQL) or an enum rebuild (MySQL, MariaDB). It is now a
``VARCHAR(32)`` checked by the application instead:

- the code reads and writes the **lower-case** id (``"google"``), so it compares
  equal to :class:`~auth_sdk_m8.schemas.base.AuthProviderType` members;
- the row stores the **upper-case** id (``"GOOGLE"``), the form the enum stored.
  The migration is then a type change only, with no data rewrite, and an issuer
  of the previous version still reads and writes the two built-in values during
  a rolling upgrade.

Which ids may sign in is decided by the provider registry
(:mod:`auth_user_service.services.oauth_providers.registry`); this type only
refuses an id that is not well formed.
"""

import re
from enum import Enum
from typing import Optional

import sqlalchemy as sa
from sqlalchemy.engine import Dialect

from auth_sdk_m8.schemas.base import PROVIDER_ID_PATTERN

#: Column width: the longest well-formed provider id.
PROVIDER_ID_MAX_LENGTH = 32

_PROVIDER_ID_RE = re.compile(PROVIDER_ID_PATTERN)


def provider_value(provider: str) -> str:
    """Return *provider* as a plain lower-case id string.

    An :class:`~auth_sdk_m8.schemas.base.AuthProviderType` member is a ``str``
    enum whose ``str()``/``format()`` is its qualified name on Python 3.12+, so
    every place that turns a provider into text goes through this helper.
    """
    if isinstance(provider, Enum):
        return str(provider.value)
    return str.__str__(provider)


def is_provider_id(value: object) -> bool:
    """Whether *value* is a well-formed provider id."""
    return isinstance(value, str) and bool(
        _PROVIDER_ID_RE.fullmatch(provider_value(value))
    )


class ProviderIdType(sa.types.TypeDecorator[str]):
    """``VARCHAR(32)`` holding a provider id upper-case; read back lower-case."""

    impl = sa.String(PROVIDER_ID_MAX_LENGTH)
    cache_ok = True

    def process_bind_param(
        self, value: Optional[str], dialect: Dialect
    ) -> Optional[str]:
        """Refuse a malformed id; store a well-formed one upper-case."""
        del dialect
        if value is None:
            return None
        if not is_provider_id(value):
            raise ValueError("invalid provider id")
        return provider_value(value).upper()

    def process_result_value(
        self, value: Optional[str], dialect: Dialect
    ) -> Optional[str]:
        """Return the stored id lower-case, as the code compares it."""
        del dialect
        return None if value is None else value.lower()
