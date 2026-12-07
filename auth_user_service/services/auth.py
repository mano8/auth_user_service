"""
AuthController.py
===================
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import secrets
from typing import Optional
from urllib.parse import quote_plus

from sqlmodel import Session, col, select

from auth_user_service.services.client_sessions import SessionController
from auth_user_service.services.generation import is_session_generation_stale
from auth_user_service.services.users import UserController
from auth_user_service.db_models.users import User
from auth_user_service.db_models.sessions import ClientSessionCreate, ClientSession
from auth_user_service.core.config import settings
from auth_user_service.core.key_ids import derive_kid
from auth_user_service.core.security import SecurityHelper
from auth_user_service.core.session_claims import SessionClaims

from fastapi import HTTPException

from auth_sdk_m8.authorization import validate_privilege_claims
from auth_sdk_m8.core.exceptions import InconsistentPrivilegeClaimsError
from auth_sdk_m8.schemas.auth import (
    ASYMMETRIC_ALGORITHMS,
    ExternalTokensData,
    TokenAccessData,
    TokenMinimalData,
    TokenSecret,
)

_logger = logging.getLogger(__name__)

# Pre-computed hash used to run bcrypt for non-existent users, eliminating the
# timing difference that would otherwise reveal valid email addresses.
_DUMMY_HASH: str = SecurityHelper.get_password_hash(secrets.token_hex(32))


def _resolve_access_secret(algo: str) -> TokenSecret:
    """Return the signing secret for access tokens based on the configured algorithm."""
    if algo in ASYMMETRIC_ALGORITHMS:
        if not settings.ACCESS_PRIVATE_KEY:
            raise ValueError(
                f"ACCESS_PRIVATE_KEY (PEM) is required to sign {algo} tokens"
            )
        return TokenSecret(secret_key=settings.ACCESS_PRIVATE_KEY, algorithm=algo)
    return TokenSecret(secret_key=settings.ACCESS_SECRET_KEY, algorithm=algo)


def _resolve_kid(algo: str) -> Optional[str]:
    """Return the key ID to embed in the JWT ``kid`` header.

    Uses ``ACCESS_KEY_ID`` from settings when explicitly configured — which
    :meth:`Settings._validate_access_key_id_binding` has already proven equal
    to :func:`derive_kid` of the loaded public key, so an explicit value and
    the fallback below now always agree.
    For asymmetric algorithms with no configured key ID, falls back to the
    canonical DER fingerprint of the public key so consumers can match keys
    via JWKS without requiring a configured key ID.
    Returns ``None`` for symmetric (HS256) algorithms — the secret must
    not be published.
    """
    if algo not in ASYMMETRIC_ALGORITHMS:
        return None
    explicit: Optional[str] = getattr(settings, "ACCESS_KEY_ID", None) or None
    if explicit:
        return explicit
    return derive_kid(settings.ACCESS_PUBLIC_KEY or "")


class AuthController:
    """
    Manages OAuth2 with PKCE for Google authorization.
    """

    @staticmethod
    def generate_code_verifier() -> str:
        """
        Generates a code_verifier for PKCE.
        """
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")

    @staticmethod
    def generate_code_challenge(code_verifier: str) -> str:
        """
        Generates a code_challenge from the code_verifier using SHA256.
        """
        digest = hashlib.sha256(code_verifier.encode()).digest()
        return base64.urlsafe_b64encode(digest).decode().rstrip("=")

    @staticmethod
    def create_state() -> str:
        """
        Creates a state parameter for OAuth2 authorization.
        """
        return secrets.token_urlsafe(16)

    @classmethod
    def get_google_login_url(
        cls, redirect_uri: Optional[str] = None
    ) -> tuple[str, str, str]:
        """Return (oauth_url, state, pkce_verifier) for Google OAuth2 with PKCE.

        The caller is responsible for assembling the OAuthSessionStore payload
        (which combines pkce_verifier with the client-supplied redirect_target
        and code_challenge) and storing it before redirecting the user.

        Args:
            redirect_uri: Fixed backend callback URI (from GOOGLE_OAUTH_REDIRECT_URI).
        """
        if not settings.GOOGLE_CLIENT_ID:
            raise HTTPException(
                status_code=503, detail="Google OAuth is not configured."
            )
        state = cls.create_state()
        code_verifier = cls.generate_code_verifier()
        code_challenge = cls.generate_code_challenge(code_verifier)

        params = {
            "response_type": "code",
            "client_id": settings.GOOGLE_CLIENT_ID.get_secret_value(),
            "redirect_uri": redirect_uri,
            "scope": "openid email profile",
            "state": state,
            "access_type": "offline",
            "prompt": "consent",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        query = "&".join(
            f"{k}={quote_plus(v)}" for k, v in params.items() if v is not None
        )
        return (
            f"https://accounts.google.com/o/oauth2/v2/auth?{query}",
            state,
            code_verifier,
        )

    @staticmethod
    def authenticate(*, session: Session, email: str, password: str) -> Optional[User]:
        """
        Authenticate a user by their email and password.

        Args:
            session (Session): The database session to use for querying.
            email (str): The email address of the user.
            password (str): The plain text password of the user.

        Returns:
            User | None: The authenticated user object
            if authentication is successful, otherwise None.
        """
        db_user = UserController.get_user_by_email(session=session, email=email)
        # Always run bcrypt regardless of whether the user exists so that response
        # time is constant and cannot be used to enumerate valid email addresses.
        if not AuthController.verify_password_constant_work(
            password, db_user.hashed_password if db_user else None
        ):
            return None
        return db_user

    @staticmethod
    def verify_password_constant_work(
        password: str, hashed_password: Optional[str]
    ) -> bool:
        """Check *password* against *hashed_password*, running bcrypt every time.

        With no stored hash (unknown account, or one without a password), the
        check still runs against a dummy hash and fails, so the response time
        does not reveal which case applied.
        """
        if not hashed_password:
            SecurityHelper.verify_password(password, _DUMMY_HASH)
            return False
        return SecurityHelper.verify_password(password, hashed_password)

    @staticmethod
    def get_tokens_expire() -> tuple[timedelta, timedelta]:
        """Get token expiration timedeltas for access and refresh tokens."""
        access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        refresh_token_expires = timedelta(minutes=settings.REFRESH_TOKEN_EXPIRE_MINUTES)
        return access_token_expires, refresh_token_expires

    @staticmethod
    def reload_persisted_user_for_signing(
        *, session: Session, user_id: object
    ) -> Optional[User]:
        """Re-read the persisted user fresh, under a row lock, for the signing path.

        The refresh path shares the single :meth:`create_auth_tokens` signing
        chokepoint with login, so before it re-signs it must read the owner's
        **current** persisted claims rather than an identity-map object populated
        earlier in the request. This reload issues a fresh query with
        ``populate_existing=True`` and ``SELECT ... FOR UPDATE`` so a refresh
        racing a role/activation change reads the committed row — its current
        ``role``/``is_superuser``/``is_active``/``auth_generation`` — immediately
        before signing (3.4). On SQLite ``FOR UPDATE`` is a no-op; the real
        contention behaviour is certified on the engine matrix
        (``tests/integration/database/``, ``TEST-DB-01``).
        """
        statement = (
            select(User)
            .where(col(User.id) == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        return session.exec(statement).first()

    @staticmethod
    def refresh_lineage_is_current(
        *, session: Session, user: User, session_jti: str
    ) -> bool:
        """Whether the refreshed session lineage is still current for *user* (3.4).

        A refresh racing a revocation must not preserve a superseded session
        lineage. The lineage is current only when *user*'s ``ClientSession`` row
        with that JTI still exists and its stamped ``auth_generation`` equals
        the owner's current generation; a missing row, or a stale/absent stamp
        (legacy ``NULL`` generations are treated as revoked, 3.5.1), means the
        lineage has been revoked. The row is looked up by its owner first (the
        indexed ``user_id``; ``jwt_jti`` has no index) with a locking read, so
        on MySQL/MariaDB ``REPEATABLE READ`` it sees a logout or revocation
        that committed while this refresh waited for the owner's row lock
        (S1D). Callers apply this only when sessions are tracked
        (non-stateless); a stateless deployment keeps no lineage and relies on
        the ``gen`` claim (:meth:`refresh_generation_is_current`).
        """
        client_session = session.exec(
            select(ClientSession)
            .where(
                col(ClientSession.user_id) == user.id,
                col(ClientSession.jwt_jti) == session_jti,
            )
            .with_for_update()
        ).first()
        if client_session is None:
            return False
        return not is_session_generation_stale(
            client_session.auth_generation, user.auth_generation
        )

    @staticmethod
    def refresh_generation_is_current(
        *, user: User, token_generation: Optional[int]
    ) -> bool:
        """Whether a refresh token's ``gen`` claim allows a refresh (S1D, N70).

        In every mode, a ``gen`` that differs from the owner's current
        generation is refused, so a refresh token cannot be chained past a
        password change, reset, deletion, or remediation. A token without
        ``gen`` was issued before the upgrade: ``stateless`` refuses it (one
        re-login after the upgrade), because nothing else would bind it;
        ``stateful``/``hybrid`` accept it, because their lineage check already
        decides, until those tokens expire.
        """
        if token_generation is None:
            return not settings.is_stateless
        return token_generation == user.auth_generation

    @staticmethod
    def create_auth_tokens(
        user: User, *, session_family: Optional[str] = None
    ) -> tuple[str, str, str]:
        """
        Create authentication tokens for a user.

        Both tokens carry ``gen`` (the owner's ``auth_generation``) and, when
        *session_family* is given, ``sid`` (S1D). ``stateless`` callers pass no
        family: that mode keeps no session row.

        Args:
            user (User): The user object for whom to create tokens.
            session_family: The session family (``sid``): new at login, the
                presented one on rotation.

        Returns:
            str: The JWT access token.
            str: The JWT refresh token.
            str: The JWT JTI key.
        """
        # Validate the persisted role/is_superuser pair before signing. This is
        # the single signing chokepoint for both login and refresh, so an
        # inconsistent row that somehow survived a write is caught here and the
        # service fails closed — it never signs an inconsistent access token.
        # Only the bounded reason code is logged; raw claim values never are.
        try:
            validate_privilege_claims(role=user.role, is_superuser=user.is_superuser)
        except InconsistentPrivilegeClaimsError as ex:
            # Codacy/Opengrep reads the logfmt template itself as a hardcoded
            # secret because it contains the word "token" (false positive, must
            # be dismissed in the Codacy UI — inline `nosemgrep` is not honored).
            # It is a format string: the only interpolated values are the bounded
            # reason code, the user id, and a timestamp. No claim value or
            # signing material is logged.
            _logger.critical(
                "event=token.sign.blocked "  # nosec B106
                "reason=%s user_id=%s ts=%s",  # nosec B106
                str(ex),
                str(user.id),
                datetime.now(timezone.utc).isoformat(),
            )
            raise HTTPException(
                status_code=500,
                detail="Could not issue token.",
            ) from ex

        access_token_expires, refresh_token_expires = AuthController.get_tokens_expire()
        algo = settings.ACCESS_TOKEN_ALGORITHM
        access_signing_secret = _resolve_access_secret(algo)
        session_claims = SessionClaims(gen=user.auth_generation, sid=session_family)

        access_token, jti = SecurityHelper.create_access_token(
            data=TokenAccessData(
                sub=str(user.id),
                full_name=user.full_name,
                email=user.email,
                avatar=user.avatar,
                is_active=user.is_active,
                email_verified=user.email_verified,
                is_superuser=user.is_superuser,
                role=user.role,
                tenant_id=str(user.tenant_id) if user.tenant_id else None,
            ),
            expires_delta=access_token_expires,
            secrets=access_signing_secret,
            issuer=settings.TOKEN_ISSUER or None,
            audience=settings.TOKEN_AUDIENCE or None,
            kid=_resolve_kid(algo),
            session_claims=session_claims,
        )
        refresh_token, _ = SecurityHelper.create_refresh_token(
            data=TokenMinimalData(
                sub=str(user.id),
                type="refresh",
            ),
            expires_delta=refresh_token_expires,
            secrets=TokenSecret(
                secret_key=settings.REFRESH_SECRET_KEY,
                algorithm=settings.REFRESH_TOKEN_ALGORITHM,
            ),
            jti=jti,
            session_claims=session_claims,
        )
        return access_token, refresh_token, jti

    @staticmethod
    def create_auth_session(
        *,
        session: Session,
        user: User,
        jti: str,
        refresh_token: str,
        external_token: Optional[ExternalTokensData] = None,
        session_family: Optional[str] = None,
    ) -> ClientSession:
        """Add or update client session, recording its family (S1D)."""
        access_token_expires, refresh_token_expires = AuthController.get_tokens_expire()
        external_access, external_refresh, external_expires = None, None, None
        if external_token is not None:
            enc_key = settings.TOKENS_ENCRYPTION_KEY.get_secret_value()
            old_enc_key = (
                settings.TOKENS_ENCRYPTION_KEY_OLD.get_secret_value()
                if settings.TOKENS_ENCRYPTION_KEY_OLD
                else None
            )
            external_access = SecurityHelper.encrypt_token(
                external_token.access.get_secret_value(), enc_key, old_enc_key
            )
            external_refresh = SecurityHelper.encrypt_token(
                external_token.refresh.get_secret_value(), enc_key, old_enc_key
            )
            external_expires = datetime.now(timezone.utc) + timedelta(
                seconds=external_token.expires
            )
        session_data = ClientSessionCreate(
            jwt_jti=jti,
            refresh_token_hash=SecurityHelper.hash_token(refresh_token),
            jwt_expires_at=datetime.now(timezone.utc) + access_token_expires,
            refresh_expires_at=datetime.now(timezone.utc) + refresh_token_expires,
            external_access_token=external_access,
            external_refresh_token=external_refresh,
            external_token_expires_at=external_expires,
        )
        session_item = SessionController.create_client_session(
            session=session,
            current_user=user,
            session_data=session_data,
            session_family=session_family,
        )
        return session_item
