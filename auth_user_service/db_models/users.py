"""
User-related database models and schemas.
These models define the structure of user data in the database and
the validation rules for user-related operations.
"""

from typing import Any, List, Optional, TYPE_CHECKING
import uuid

import sqlalchemy as sa
from pydantic import EmailStr, ValidationError, field_validator, model_validator
from sqlalchemy import Column
from sqlmodel import Field, Relationship, SQLModel, Uuid

from auth_sdk_m8.authorization import validate_privilege_claims
from auth_sdk_m8.schemas.base import AuthProviderType, ProviderId, RoleType
from auth_sdk_m8.models.shared import TimestampMixin
from auth_sdk_m8.utils.email import normalize_email
from auth_user_service.core.db_utils import get_table_args, prefixed_tables
from auth_user_service.db_models.provider import (
    PROVIDER_ID_MAX_LENGTH,
    ProviderIdType,
)

# Named DB check constraint enforcing the canonical role/flag invariant
# ``is_superuser <=> role == SUPERADMIN``. SQLAlchemy persists the native enum
# **member name** ``'SUPERADMIN'`` (verified per dialect: PostgreSQL native enum,
# MySQL/MariaDB ``ENUM`` label, SQLite VARCHAR surrogate — all store the uppercase
# member name), so the equivalence compares against that literal. Both operands
# are ``NOT NULL`` in the schema, so NULL is rejected by ``NOT NULL`` (a SQL CHECK
# passes on UNKNOWN); the CHECK rejects both non-NULL mismatch directions.
_SUPERUSER_ROLE_CHECK_NAME = "ck_user_superuser_role_consistency"
_SUPERUSER_ROLE_CHECK_SQL = "is_superuser = (role = 'SUPERADMIN')"

# An external identity is bound per provider (C4): two providers' subject
# spaces never share one namespace (GitHub's subjects are integers, Google's
# are digit strings), so the same subject under two providers is two accounts.
_PROVIDER_SUBJECT_UNIQUE_NAME = "uq_user_provider_oauth_user_id"

# First authorization generation stamped on a new user (3.5.1). Defined here in
# the dependency-free db_models layer and re-exported by
# ``services.generation`` (which imports these models), so callers reference a
# single value without the models depending on the services layer.
GENERATION_START = 1

if TYPE_CHECKING:
    from auth_user_service.db_models.api_keys import ApiKey, RateLimit
    from auth_user_service.db_models.sessions import ClientSession


def _reject_client_is_superuser(data: Any) -> Any:
    """Reject a client-submitted ``is_superuser`` on a public/admin request body.

    ``is_superuser`` is server-derived from the role (``_derive_is_superuser``)
    and never an accepted client input (§3.1: "no caller can submit both
    privilege fields"). Checked in ``mode="before"`` against the raw payload so
    an undeclared key (e.g. on :class:`UserRegister`, which has no
    ``is_superuser`` field at all) is caught before pydantic silently drops it,
    not just a declared-but-overridden one. Only dict payloads (an HTTP JSON
    body) are checked — trusted internal callers that construct the model from
    keyword arguments go through the unguarded :class:`UserCreate` instead.
    """
    if isinstance(data, dict) and "is_superuser" in data:
        raise ValueError("is_superuser cannot be submitted by the client")
    return data


def _check_avatar_url(v: object) -> object:
    """Reject non-URL avatar values; only http/https URLs accepted."""
    if v is None:
        return v
    if not isinstance(v, str):
        raise ValueError("avatar must be a string URL")
    if any(c.isspace() for c in v):
        raise ValueError("avatar URL must not contain whitespace")
    if not v.startswith(("http://", "https://")):
        raise ValueError("avatar must be an http:// or https:// URL")
    host_part = v.split("://", 1)[1].split("/")[0]
    if not host_part or host_part.startswith(("?", "#")):
        raise ValueError("avatar URL must include a valid host")
    return v


# ---------------------------------------------------------------
# ---------------------------------------------------------------
# ------- User
# ---------------------------------------------------------------
# ---------------------------------------------------------------
# Shared properties


class UserBase(TimestampMixin, SQLModel):
    """
    Shared fields for all User schemas.
    """

    provider: ProviderId = Field(
        default=AuthProviderType.PASSWORD.value,
        max_length=PROVIDER_ID_MAX_LENGTH,
        sa_type=ProviderIdType,
        sa_column_kwargs={"nullable": False},
        description="Authentication provider id (an open set; see db_models.provider)",
    )
    email: EmailStr = Field(
        max_length=255,
        sa_column_kwargs={"unique": True, "nullable": False, "index": True},
        description="User email address",
    )
    full_name: Optional[str] = Field(
        default=None,
        max_length=100,
        description="User full name",
    )
    avatar: Optional[str] = Field(
        default=None,
        max_length=255,
        description="HTTP/HTTPS URL to user avatar image",
    )
    is_active: bool = Field(
        default=True,
        description="Flag indicating if the user account is active",
    )
    email_verified: bool = Field(
        default=False,
        description="Flag indicating if the user's email has been verified",
    )
    is_superuser: bool = Field(
        default=False,
        description="Flag for built-in superuser privileges",
    )
    role: RoleType = Field(
        default=RoleType.USER,
        description="Role assigned to the user for access control",
    )

    @field_validator("email", mode="before")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        """Normalise email to lowercase and strip whitespace."""
        return normalize_email(v)

    @field_validator("avatar", mode="before")
    @classmethod
    def validate_avatar_url(cls, v: object) -> object:
        """Reject non-URL avatar values; only http/https URLs accepted."""
        return _check_avatar_url(v)


class UserCreate(UserBase):
    """
    Schema for creating a new user.

    - PASSWORD provider requires `password` and disallows `oauth_user_id`.
    - Every OAuth provider requires `oauth_user_id` and disallows `password`.
    """

    password: Optional[str] = Field(
        default=None,
        min_length=8,
        max_length=128,
        description="Plain-text password (hashed internally)",
    )
    oauth_user_id: Optional[str] = Field(
        default=None,
        max_length=256,
        description="OAuth provider user identifier",
    )

    @model_validator(mode="after")
    def check_provider_fields(self) -> "UserCreate":
        """
        Validates fields based on the `provider`:
        - If PASSWORD, ensures `password` is provided and `oauth_user_id` is None.
        - For any OAuth provider, ensures `oauth_user_id` is provided and
          `password` is None.
        """
        if self.provider == AuthProviderType.PASSWORD:
            if not self.password:
                raise ValidationError(  # type: ignore[call-arg]
                    [
                        {
                            "loc": ("password",),
                            "msg": "Password required for PASSWORD provider",
                            "type": "value_error.missing",
                        }
                    ],
                    model=type(self),
                )
            if self.oauth_user_id is not None:
                raise ValidationError(  # type: ignore[call-arg]
                    [
                        {
                            "loc": ("oauth_user_id",),
                            "msg": "oauth_user_id must be None for PASSWORD provider",
                            "type": "value_error",
                        }
                    ],
                    model=type(self),
                )

        if self.provider != AuthProviderType.PASSWORD:
            if not self.oauth_user_id:
                raise ValidationError(  # type: ignore[call-arg]
                    [
                        {
                            "loc": ("oauth_user_id",),
                            "msg": "oauth_user_id required for an OAuth provider",
                            "type": "value_error.missing",
                        }
                    ],
                    model=type(self),
                )
            if self.password is not None:
                raise ValidationError(  # type: ignore[call-arg]
                    [
                        {
                            "loc": ("password",),
                            "msg": "password must be None for an OAuth provider",
                            "type": "value_error",
                        }
                    ],
                    model=type(self),
                )

        return self


class UserAdminCreate(UserCreate):
    """The admin-facing ``POST /users/new_user/`` request body (G8-9).

    Identical to :class:`UserCreate` except that it rejects a client-submitted
    ``is_superuser`` instead of silently overriding it. Internal callers that
    construct a user programmatically (bootstrap seeding, OAuth provisioning)
    keep using the unguarded :class:`UserCreate` directly and may still set the
    server-derived flag explicitly; only this stricter subclass is exposed as a
    route's request-body type.
    """

    @model_validator(mode="before")
    @classmethod
    def _reject_is_superuser(cls, data: Any) -> Any:
        """Reject a submitted ``is_superuser`` (G8-9); see the shared helper."""
        return _reject_client_is_superuser(data)


class UserRegister(SQLModel):
    """
    Payload for new user self-registration.
    """

    email: EmailStr = Field(..., max_length=255, description="User email address")

    @model_validator(mode="before")
    @classmethod
    def _reject_is_superuser(cls, data: Any) -> Any:
        """Reject a submitted ``is_superuser`` (G8-9); see the shared helper."""
        return _reject_client_is_superuser(data)

    @field_validator("email", mode="before")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        """Normalise email to lowercase and strip whitespace."""
        return normalize_email(v)

    password: str = Field(
        ..., min_length=8, max_length=128, description="Plain-text password"
    )
    full_name: Optional[str] = Field(
        default=None, max_length=100, description="User full name"
    )


class UserUpdate(SQLModel):
    """
    Fields allowed for updating a user record.
    Pass current `provider` to enforce proper validation.
    """

    email: Optional[EmailStr] = Field(
        default=None,
        max_length=255,
        description="Updated email address",
    )

    @field_validator("email", mode="before")
    @classmethod
    def normalise_email(cls, v: str | None) -> str | None:
        """Normalise email to lowercase and strip whitespace."""
        if v is None:
            return v
        return normalize_email(v)

    full_name: Optional[str] = Field(
        default=None,
        max_length=100,
        description="Updated user full name",
    )
    avatar: Optional[str] = Field(
        default=None,
        max_length=255,
        description="Updated avatar URL",
    )
    password: Optional[str] = Field(
        default=None,
        min_length=8,
        max_length=128,
        description="New plain-text password (if provider=PASSWORD)",
    )
    oauth_user_id: Optional[str] = Field(
        default=None,
        max_length=256,
        description="OAuth provider user ID (if provider is an OAuth provider)",
    )
    role: Optional[RoleType] = Field(
        default=None,
        description="New role for the user (admin only)",
    )
    is_active: Optional[bool] = Field(
        default=None,
        description="Activate/deactivate the account (admin only). An activation "
        "transition is an authorization-state change: it bumps the generation and "
        "revokes sessions, and deactivation additionally revokes the owner's API "
        "keys (never un-revoked on reactivation, 3.11). Applied only by the "
        "route-owned superuser-set transaction, never a bare field write.",
    )
    provider: Optional[ProviderId] = None  # for validation context

    @field_validator("avatar", mode="before")
    @classmethod
    def validate_avatar_url(cls, v: object) -> object:
        """Reject non-URL avatar values; only http/https URLs accepted."""
        return _check_avatar_url(v)

    @model_validator(mode="after")
    def enforce_provider_rules(self) -> "UserUpdate":
        """
        Ensures fields align with the `provider`:
        - PASSWORD provider disallows `oauth_user_id`.
        - Every OAuth provider disallows `password`.
        """
        if (
            self.provider == AuthProviderType.PASSWORD
            and self.oauth_user_id is not None
        ):
            raise ValidationError(  # type: ignore[call-arg]
                [
                    {
                        "loc": ("oauth_user_id",),
                        "msg": "Cannot set oauth_user_id on PASSWORD provider",
                        "type": "value_error",
                    }
                ],
                model=type(self),
            )

        if (
            self.provider is not None
            and self.provider != AuthProviderType.PASSWORD
            and self.password is not None
        ):
            raise ValidationError(  # type: ignore[call-arg]
                [
                    {
                        "loc": ("password",),
                        "msg": "Cannot set password on an OAuth provider",
                        "type": "value_error",
                    }
                ],
                model=type(self),
            )

        return self


class UserUpdateMe(SQLModel):
    """
    Payload allowing users to update their own profile fields.
    """

    email: Optional[EmailStr] = Field(
        default=None,
        max_length=255,
        description="Updated email address",
    )

    @field_validator("email", mode="before")
    @classmethod
    def normalise_email(cls, v: str | None) -> str | None:
        """Normalise email to lowercase and strip whitespace."""
        if v is None:
            return v
        return normalize_email(v)

    full_name: Optional[str] = Field(
        default=None,
        max_length=100,
        description="Updated full name",
    )
    avatar: Optional[str] = Field(
        default=None,
        max_length=255,
        description="Updated avatar URL",
    )

    current_password: Optional[str] = Field(
        default=None,
        min_length=8,
        max_length=128,
        description="Existing password, required when a PASSWORD account changes "
        "its email. Checked, never stored.",
    )

    @field_validator("avatar", mode="before")
    @classmethod
    def validate_avatar_url(cls, v: object) -> object:
        """Reject non-URL avatar values; only http/https URLs accepted."""
        return _check_avatar_url(v)


class UpdatePassword(SQLModel):
    """
    Schema for password change endpoint.
    """

    current_password: str = Field(
        ...,
        min_length=8,
        max_length=128,
        description="Existing password to validate identity",
    )
    new_password: str = Field(
        ...,
        min_length=8,
        max_length=128,
        description="New password to replace the existing one",
    )


class User(UserBase, table=True):
    """
    Database model representing a user record.
    Contains hashed credentials and relationships.
    """

    __tablename__ = prefixed_tables("user")
    __table_args__ = (
        sa.CheckConstraint(
            _SUPERUSER_ROLE_CHECK_SQL,
            name=_SUPERUSER_ROLE_CHECK_NAME,
        ),
        sa.UniqueConstraint(
            "provider", "oauth_user_id", name=_PROVIDER_SUBJECT_UNIQUE_NAME
        ),
        get_table_args(),
    )

    @model_validator(mode="after")
    def _validate_privilege_claim_consistency(self) -> "User":
        """Reject a ``role``/``is_superuser`` pair outside the canonical table.

        Mirrors the DB check constraint at the model layer so the service create
        path (``User.model_validate``) fails closed on an inconsistent pair.
        Direct ORM construction skips this hook (SQLModel table models do not
        validate on ``__init__``); the DB constraint stays authoritative for
        direct SQL and race paths.
        """
        validate_privilege_claims(self.role, self.is_superuser)
        return self

    id: uuid.UUID = Field(
        # ``default_factory`` mirrors the ``sa_column``'s ``default``: the
        # column-level one is applied by SQLAlchemy at INSERT, so the model's
        # own constructor still declared ``id`` as required and sqlmodel
        # 0.0.46 reports every construction site as missing it. Declaring it
        # here makes the type match what the row actually is.
        default_factory=uuid.uuid4,
        sa_column=Column(
            "id",
            Uuid(as_uuid=True),
            default=uuid.uuid4,
            primary_key=True,
            index=True,
        ),
        description="Unique user identifier (UUID)",
    )
    hashed_password: Optional[str] = Field(
        default=None,
        min_length=60,
        max_length=255,
        description="Bcrypt password hash",
    )
    # Unique per provider only (``uq_user_provider_oauth_user_id``, C4).
    oauth_user_id: Optional[str] = Field(
        default=None,
        max_length=256,
        description="OAuth provider user ID",
    )
    telegram_id: Optional[str] = Field(
        default=None,
        unique=True,
        max_length=256,
        description="Telegram user ID",
    )
    tenant_id: Optional[uuid.UUID] = Field(
        default=None,
        index=True,
        description="Tenant the user belongs to (nullable; set out-of-band)",
    )
    # Monotonic per-user authorization generation (revocation watermark, 3.5.1).
    # Issuer-owned and never client-settable; kept off every public/admin payload
    # (this column lives on the table model only). ``NOT NULL`` with default 1;
    # incremented on role/is_active changes and repair by GenerationController.
    auth_generation: int = Field(
        default=GENERATION_START,
        sa_column=Column(
            "auth_generation",
            sa.BigInteger,
            nullable=False,
            default=GENERATION_START,
            server_default=sa.text("1"),
        ),
        description="Monotonic per-user authorization generation (revocation "
        "watermark, 3.5.1).",
    )
    api_keys: List["ApiKey"] = Relationship(
        back_populates="user",
        cascade_delete=True,
    )
    rate_limits: List["RateLimit"] = Relationship(
        back_populates="user",
        cascade_delete=True,
    )
    sessions: List["ClientSession"] = Relationship(
        back_populates="user",
        cascade_delete=True,
    )


class UserPublic(UserBase):
    """
    Public representation of a user (safely excludes private fields).
    """

    id: uuid.UUID


class UserAuthorizationUpdate(UserPublic):
    """Result of an admin user update, carrying the role-change contract fields.

    Extends the public user with the two fields the role-change endpoint must
    surface once the single transaction commits (3.5.2): the post-change
    ``auth_generation`` (an opaque monotonic cache-tag counter) and
    ``revocation_enqueued`` — ``True`` when revocation side effects were durably
    enqueued to the outbox, ``False`` for a pure profile update. The endpoint
    returns ``200`` with this body, never a post-commit ``503``/``202``.
    """

    auth_generation: int = Field(
        description="Owner's current authorization generation after the update "
        "(opaque monotonic counter used for cache tagging, 3.5.2).",
    )
    revocation_enqueued: bool = Field(
        description="Whether revocation side effects were durably enqueued to the "
        "transactional outbox for post-commit propagation (3.5.2).",
    )


class UsersPublic(SQLModel):
    """
    Wrapper for paginated user lists.
    """

    data: List[UserPublic] = Field(
        description="List of public user objects",
    )
    count: int = Field(
        description="Total number of users available",
    )
