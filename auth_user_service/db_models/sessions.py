"""
Client session models for managing user sessions and tokens.
This module defines the database models and schemas for client sessions,
"""

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Optional
from sqlalchemy import BigInteger, String
from sqlmodel import Column, Field, ForeignKey, Relationship, SQLModel, Uuid
from auth_sdk_m8.schemas.base import ProviderId
from auth_sdk_m8.models.shared import TimestampMixin
from auth_user_service.db_models.provider import (
    PROVIDER_ID_MAX_LENGTH,
    ProviderIdType,
)
from auth_user_service.core.db_utils import (
    get_table_args,
    prefixed_fk,
    prefixed_tables,
)

if TYPE_CHECKING:
    from auth_user_service.db_models.users import User


# ---------------------------------------------------------------
# ---------------------- SESSION MODELS ------------------------
# ---------------------------------------------------------------
class ClientSessionBase(TimestampMixin, SQLModel):
    """
    Shared fields for session schemas, now including both
    internal (JWT) and external (OAuth provider) token tracking.
    """

    provider: ProviderId = Field(
        max_length=PROVIDER_ID_MAX_LENGTH,
        sa_type=ProviderIdType,
        sa_column_kwargs={"nullable": False},
        description="Login provider id for this session (an open set)",
    )
    jwt_jti: str = Field(
        sa_column_kwargs={"nullable": False},
        min_length=16,
        max_length=128,
        description="Internal JWT unique identifier (JTI)",
    )
    refresh_token_hash: str = Field(
        sa_column_kwargs={"nullable": False},
        min_length=64,
        max_length=128,
        description="Hash of the internal refresh token",
    )
    jwt_expires_at: datetime = Field(
        nullable=False,
        description="Internal JWT expiration timestamp (UTC)",
    )
    refresh_expires_at: datetime = Field(
        nullable=False,
        description="Internal refresh token expiration timestamp (UTC)",
    )

    revoked: bool = Field(
        default=False,
        sa_column_kwargs={"nullable": False},
        description="Whether this session has been manually revoked",
    )

    # **External (Google) tokens**
    external_access_token: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="Google OAuth access token",
    )
    external_refresh_token: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="Google OAuth refresh token",
    )
    external_token_expires_at: Optional[datetime] = Field(
        default=None,
        description="Google OAuth token expiration timestamp (UTC)",
    )


class ClientSessionCreate(SQLModel):
    """
    Input schema for creating a new client session,
    now accepting external Google tokens too.
    """

    jwt_jti: str = Field(
        sa_column_kwargs={"nullable": False},
        min_length=16,
        max_length=128,
        description="Internal JWT ID (JTI)",
    )
    refresh_token_hash: str = Field(
        sa_column_kwargs={"nullable": False},
        min_length=64,
        max_length=128,
        description="Hash of internal refresh token",
    )
    jwt_expires_at: datetime = Field(
        nullable=False,
        description="Internal JWT expiration",
    )
    refresh_expires_at: datetime = Field(
        nullable=False,
        description="Internal refresh token expiration",
    )
    external_access_token: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="Google OAuth access token",
    )
    external_refresh_token: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="Google OAuth refresh token",
    )
    external_token_expires_at: Optional[datetime] = Field(
        default=None,
        description="Google OAuth token expiration",
    )


class ClientSessionUpdateExternal(SQLModel):
    """
    Input schema for creating a new client session,
    now accepting external Google tokens too.
    """

    external_access_token: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="Google OAuth access token",
    )
    external_refresh_token: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="Google OAuth refresh token",
    )
    external_token_expires_at: Optional[datetime] = Field(
        default=None,
        description="Google OAuth token expiration",
    )


class ClientSession(ClientSessionBase, SQLModel, table=True):
    """
    Database model for storing user sessions with full token metadata.
    """

    __tablename__ = prefixed_tables("client_session")
    __table_args__ = (get_table_args(),)
    id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        primary_key=True,
        index=True,
        description="ClientSession ID",
    )
    user_id: uuid.UUID = Field(
        sa_column=Column(
            "user_id",
            Uuid(as_uuid=True),
            ForeignKey(prefixed_fk("user", "id"), ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        description="Owner user ID",
    )

    # Owner's authorization generation stamped at issuance (3.5.1). Nullable in
    # Expand: legacy sessions predating this column carry ``NULL`` and are treated
    # as revoked at runtime (never backfilled); the column becomes ``NOT NULL``
    # only in Enforce, after the cutover revokes every legacy session.
    auth_generation: Optional[int] = Field(
        default=None,
        sa_column=Column(
            "auth_generation",
            BigInteger,
            nullable=True,
        ),
        description="Owner's authorization generation at issuance; NULL/absent "
        "is treated as revoked (3.5.1).",
    )

    # Session family (S1D, N91): random at each login and kept on every
    # rotation, so logout ends the presented credential's family whatever its
    # current JTI, and never another login's. Additive and nullable: a row
    # written before the upgrade has none, and its tokens carry no ``sid``.
    session_family: Optional[str] = Field(
        default=None,
        sa_column=Column("session_family", String(64), nullable=True),
        description="Session family: random at login, kept on rotation (S1D).",
    )

    user: "User" = Relationship(
        back_populates="sessions",
    )


class ClientSessionPublic(TimestampMixin, SQLModel):
    """
    Public representation of a session.

    Deliberately does NOT inherit from ``ClientSessionBase``: that base carries
    the secret material (``refresh_token_hash`` and the encrypted
    ``external_access_token`` / ``external_refresh_token``), and inheriting it
    would serialise those secrets back out — even to a superuser. Only
    non-secret session metadata is listed here; the encrypted-token *expiry*
    is exposed, but the token values are not.
    """

    id: uuid.UUID = Field(description="ClientSession ID")
    provider: ProviderId = Field(description="Login provider id for this session")
    jwt_jti: str = Field(description="Internal JWT unique identifier (JTI)")
    jwt_expires_at: datetime = Field(description="Internal JWT expiration (UTC)")
    refresh_expires_at: datetime = Field(
        description="Internal refresh token expiration (UTC)"
    )
    revoked: bool = Field(description="Whether this session has been revoked")
    external_token_expires_at: Optional[datetime] = Field(
        default=None,
        description="Google OAuth token expiration timestamp (UTC)",
    )


class ClientSessionsPublic(SQLModel):
    """
    Container model for multiple public item representations.

    Attributes:
        data (list[ClientSessionPublic]): List of public item models.
        count (int): Total count of items.
    """

    # Must be the public model, not the table model — otherwise the list
    # endpoint serialises refresh_token_hash + encrypted external tokens.
    data: list[ClientSessionPublic]
    count: int
