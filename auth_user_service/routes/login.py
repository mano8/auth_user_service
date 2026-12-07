"""
Authentication Views (Login, Logout, Refresh)

Handles email/password login and refresh-token rotation, issuing internal JWTs,
persisting session metadata, and managing token revocation via Redis.
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, NoReturn, Optional

from redis import Redis

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from fastapi.security import OAuth2PasswordRequestForm

from auth_sdk_m8.core.exceptions import InvalidToken
from auth_sdk_m8.models.shared import Token
from auth_sdk_m8.schemas.auth import TokenSecret
from auth_sdk_m8.schemas.base import ResponseMessage

from auth_user_service.core.client import (
    LoginIpRateLimiter,
    LoginRateLimiter,
    RedisRefreshStore,
    RefreshRateLimiter,
)
from auth_user_service.core.client_ip import resolve_client_ip
from auth_user_service.core.config import settings
from auth_sdk_m8.observability.metrics import get as _get_metrics
from auth_user_service.core.deps import (
    CurrentUser,
    RedisDep,
    SessionDep,
    TokenDep,
    _access_validator,
)
from auth_user_service.core.security import SecurityHelper
from auth_user_service.core.session_claims import (
    SessionClaims,
    new_session_family,
    read_session_claims,
)
from auth_user_service.db_models.users import UserPublic
from auth_user_service.services.auth import AuthController, VerifiedPassword
from auth_user_service.services.client_sessions import SessionController
from auth_user_service.services.logout import (
    LogoutController,
    PresentedCredential,
    plan_logout,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["login"], prefix="/login")

_SECURE_COOKIE = settings.ENVIRONMENT != "local"
_REFRESH_TTL_SECONDS = settings.REFRESH_TOKEN_EXPIRE_MINUTES * 60

_REFRESH_SECRETS = TokenSecret(
    secret_key=settings.REFRESH_SECRET_KEY,
    algorithm=settings.REFRESH_TOKEN_ALGORITHM,
)
_REFRESH_OLD_SECRETS: TokenSecret | None = (
    TokenSecret(
        secret_key=settings.REFRESH_SECRET_KEY_OLD,
        algorithm=settings.REFRESH_TOKEN_ALGORITHM,
    )
    if settings.REFRESH_SECRET_KEY_OLD is not None
    else None
)


def _get_refresh_cookie(
    t: str = Cookie(None, alias="refresh_token"),
) -> str:
    """Extract refresh token from HttpOnly cookie for FastAPI dependency injection."""
    return SecurityHelper.get_refresh_token_from_cookie(t)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _enforce_login_rate_limit(
    redis: Optional[Redis], email: str, ip: str, _m: Any
) -> None:
    """Check and enforce the login rate limit. Raises 429 or 503 as appropriate."""
    if redis is not None:
        window = settings.LOGIN_RATE_LIMIT_WINDOW_MINUTES * 60
        email_limiter = LoginRateLimiter(
            redis,
            settings.LOGIN_RATE_LIMIT_REQUESTS,
            window,
        )
        ip_limiter = LoginIpRateLimiter(
            redis,
            settings.LOGIN_IP_RATE_LIMIT_REQUESTS,
            window,
        )
        # Evaluate both windows unconditionally so each counter advances even
        # when the other is already over limit — a username-rotating spray must
        # still accrue against the per-IP cap.
        email_ok = email_limiter.is_allowed(email)
        ip_ok = ip_limiter.is_allowed(ip)
        if not (email_ok and ip_ok):
            if _m and _m.login_attempts_total:
                _m.login_attempts_total.labels(result="rate_limited").inc()
            logger.warning("event=login.rate_limited ip=%s ts=%s", ip, _now_iso())
            raise HTTPException(
                status_code=429,
                detail="Too many login attempts. Try again in 15 minutes.",
            )
        return
    _mode = settings.effective_failure_mode("rate_limit")
    if _m and _m.degraded_decision_total:
        _m.degraded_decision_total.labels(
            control="rate_limit", mode=_mode, reason="redis_unavailable"
        ).inc()
    if _mode == "fail_closed":
        raise HTTPException(
            status_code=503,
            detail="Rate limiting service temporarily unavailable",
        )


def _enforce_refresh_rate_limit(
    redis: Optional[Redis], user_id: Any, ip: str, _m: Any
) -> None:
    """Check and enforce the refresh rate limit. Raises 429 or 503 as appropriate."""
    if redis is not None:
        if not RefreshRateLimiter(
            redis,
            settings.REFRESH_RATE_LIMIT_REQUESTS,
            settings.REFRESH_RATE_LIMIT_WINDOW_MINUTES * 60,
        ).is_allowed(str(user_id)):
            if _m and _m.token_refresh_total:
                _m.token_refresh_total.labels(result="rate_limited").inc()
            logger.warning(
                "event=refresh.rate_limited user_id=%s ip=%s ts=%s",
                str(user_id),
                ip,
                _now_iso(),
            )
            raise HTTPException(
                status_code=429,
                detail="Too many refresh attempts. Try again later.",
            )
        return
    _mode = settings.effective_failure_mode("rate_limit")
    if _m and _m.degraded_decision_total:
        _m.degraded_decision_total.labels(
            control="rate_limit", mode=_mode, reason="redis_unavailable"
        ).inc()
    if _mode == "fail_closed":
        raise HTTPException(
            status_code=503,
            detail="Rate limiting service temporarily unavailable",
        )


def _check_refresh_allowlist(
    redis: Optional[Redis], old_jti: str, response: Any, _m: Any
) -> None:
    """Verify refresh JTI is in the allowlist. Raises 503/401 as appropriate."""
    if redis is None:
        _mode = settings.effective_failure_mode("refresh_validation")
        if _m and _m.degraded_decision_total:
            _m.degraded_decision_total.labels(
                control="refresh_validation", mode=_mode, reason="redis_unavailable"
            ).inc()
        if _mode == "fail_closed":
            raise HTTPException(
                status_code=503,
                detail="Authentication service temporarily unavailable",
            )
        return
    if not RedisRefreshStore(redis).is_valid(old_jti):
        if _m and _m.token_refresh_total:
            _m.token_refresh_total.labels(result="revoked").inc()
        response.delete_cookie(key="refresh_token")
        raise HTTPException(status_code=401, detail="Token revoked or reused")


def _refuse_login(reason: str, ip: str, _m: Any) -> NoReturn:
    """The one answer for every refused password login: counted, logged, 400."""
    if _m and _m.login_attempts_total:
        _m.login_attempts_total.labels(result=reason).inc()
    logger.warning("event=login.failure reason=%s ip=%s ts=%s", reason, ip, _now_iso())
    raise HTTPException(
        status_code=400,
        detail="Invalid credentials or inactive user",
    )


@router.post("/access-token", response_model=Token)
def login_access_token(
    request: Request,
    response: Response,
    session: SessionDep,
    redis: RedisDep,
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
) -> Token:
    """Authenticate via email/password and issue JWT tokens."""
    email = form_data.username
    ip = resolve_client_ip(request)

    if "\x00" in email or "\x00" in form_data.password:
        raise HTTPException(status_code=422, detail="Invalid characters in credentials")

    _m = _get_metrics()
    _enforce_login_rate_limit(redis, email, ip, _m)

    user = AuthController.authenticate(
        session=session,
        email=email,
        password=form_data.password,
    )
    if not user or not user.is_active:
        _refuse_login("inactive_user" if user else "wrong_credentials", ip, _m)

    # Serialized with every other session writer (S1F, N98): the hash check
    # above ran unlocked, so under the owner's row lock the login proceeds only
    # if the account still holds that hash at the same generation. Otherwise a
    # password change or revocation committed in between, and the answer is
    # the wrong-password one: same response, and the limiter is not reset.
    owner = AuthController.lock_verified_login(session, VerifiedPassword.of(user))
    if owner is None:
        _refuse_login("wrong_credentials", ip, _m)
    locked_user = owner.user

    # Each login starts a new session family (S1D); stateless keeps none.
    family = None if settings.is_stateless else new_session_family()
    access_token, refresh_token, jti = AuthController.create_auth_tokens(
        user=locked_user, session_family=family
    )
    user_id = locked_user.id

    if settings.is_stateless:
        # No session row: end the transaction to release the lock.
        session.rollback()
    else:
        AuthController.create_auth_session(
            session=session,
            owner=owner,
            jti=jti,
            refresh_token=refresh_token,
            session_family=family,
        )
        if redis is not None:
            RedisRefreshStore(redis).register(jti, _REFRESH_TTL_SECONDS)

    if redis is not None:
        LoginRateLimiter(redis).reset(email)

    if _m and _m.login_attempts_total:
        _m.login_attempts_total.labels(result="success").inc()

    logger.info(
        "event=login.success user_id=%s ip=%s ts=%s", str(user_id), ip, _now_iso()
    )

    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=_SECURE_COOKIE,
        samesite="strict",
        max_age=settings.REFRESH_TOKEN_COOKIE_EXPIRE_SECONDS,
    )
    return Token(access_token=access_token)


# ── Private helpers for refresh-token and logout routes ───────────────────────


def _decode_refresh_or_raise(refresh_token: str, _m: Any) -> tuple:
    """Decode a refresh token and return (user_id, old_jti) or raise 401."""
    try:
        return SecurityHelper.decode_refresh_token(
            refresh_token,
            secrets=_REFRESH_SECRETS,
            return_jti=True,
            old_secrets=_REFRESH_OLD_SECRETS,
        )
    except InvalidToken as err:
        if _m and _m.token_refresh_total:
            _m.token_refresh_total.labels(result="invalid").inc()
        raise HTTPException(status_code=401, detail=str(err)) from err


def _refresh_claims(refresh_token: str) -> SessionClaims:
    """The ``gen``/``sid`` of a refresh token the SDK decoder just verified."""
    return read_session_claims(refresh_token)


def _presented_access(token: str) -> Optional[PresentedCredential]:
    """The verified access token as logout evidence, or ``None`` (S1D)."""
    try:
        payload = _access_validator.validate_access_token(token)
        user_id = uuid.UUID(payload.sub)
    except (InvalidToken, ValueError):
        return None
    if payload.exp is not None:
        expires_at = datetime.fromtimestamp(payload.exp, tz=timezone.utc)
    else:
        expires_at = datetime.now(timezone.utc) + timedelta(
            minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
        )
    return PresentedCredential(
        user_id=user_id,
        jti=payload.jti,
        family=read_session_claims(token).sid,
        expires_at=expires_at,
    )


def _presented_refresh(refresh_token: Optional[str]) -> Optional[PresentedCredential]:
    """The verified refresh cookie as logout evidence, or ``None`` (S1D).

    Its JTI is also the JTI of the access token issued with it, so its
    blacklist entry is bounded by the access-token lifetime.
    """
    if not refresh_token:
        return None
    try:
        user_id, refresh_jti = SecurityHelper.decode_refresh_token(
            refresh_token,
            secrets=_REFRESH_SECRETS,
            return_jti=True,
            old_secrets=_REFRESH_OLD_SECRETS,
        )
    except InvalidToken:
        return None
    return PresentedCredential(
        user_id=user_id,
        jti=refresh_jti,
        family=_refresh_claims(refresh_token).sid,
        expires_at=datetime.now(timezone.utc)
        + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    )


@router.post("/refresh-token/", response_model=Token)
def login_refresh_token(
    request: Request,
    response: Response,
    session: SessionDep,
    redis: RedisDep,
    refresh_token: str = Depends(_get_refresh_cookie),
) -> Token:
    """Refresh access token using a valid refresh token.

    The old JTI is atomically swapped for the new one (rotation).
    Presenting an already-consumed JTI is treated as a reuse attack and
    immediately rejected — the allowlist entry will be absent.
    """
    ip = resolve_client_ip(request)
    _m = _get_metrics()

    user_id, old_jti = _decode_refresh_or_raise(refresh_token, _m)

    _enforce_refresh_rate_limit(redis, user_id, ip, _m)

    # Allowlist check: stateful/hybrid modes require the JTI to be registered.
    if not settings.is_stateless:
        _check_refresh_allowlist(redis, old_jti, response, _m)

    # Re-read the persisted user fresh under a row lock before signing: the
    # refresh path must not sign against a stale identity-map object, and it must
    # observe the owner's current role/is_superuser/is_active/auth_generation so a
    # refresh racing a role/activation change cannot mint a token with stale
    # claims (3.4). create_auth_tokens then validates the canonical claim pair.
    # The owner's row lock also orders this refresh with login, the Google
    # callback, logout, and every revocation (S1F, N98): it is held until the
    # rotated row commits, so a newer login is either seen by the lineage check
    # below or overwrites this rotation, never the reverse.
    owner = AuthController.lock_owner_for_signing(session=session, user_id=user_id)
    if owner is None or owner.user.is_active is not True:
        raise HTTPException(status_code=401, detail="Invalid user or inactive user")
    user = owner.user

    # Generation binding, every mode (S1D, N70): a refresh token minted before
    # a password change, reset, remediation, or role change carries an older
    # ``gen`` and cannot be chained past it. stateless also refuses a token
    # without ``gen`` (one re-login after the upgrade).
    claims = _refresh_claims(refresh_token)
    if not AuthController.refresh_generation_is_current(
        user=user, token_generation=claims.gen
    ):
        if _m and _m.token_refresh_total:
            _m.token_refresh_total.labels(result="revoked").inc()
        response.delete_cookie(key="refresh_token")
        raise HTTPException(status_code=401, detail="Session revoked or superseded")

    # Generation revalidation under the row lock: a refresh racing a revocation
    # must not preserve the superseded session lineage. This is DB-authoritative
    # (independent of the Redis allowlist) and applies only when sessions are
    # tracked; a stale/absent generation is treated as revoked (3.4, 3.5.1).
    if not settings.is_stateless and not AuthController.refresh_lineage_is_current(
        session=session, user=user, session_jti=old_jti
    ):
        if _m and _m.token_refresh_total:
            _m.token_refresh_total.labels(result="revoked").inc()
        response.delete_cookie(key="refresh_token")
        raise HTTPException(status_code=401, detail="Session revoked or superseded")

    # Rotation keeps the session family; a pre-upgrade token without one
    # starts a family here. stateless keeps none.
    family = None if settings.is_stateless else (claims.sid or new_session_family())
    access_token, new_refresh_token, new_jti = AuthController.create_auth_tokens(
        user=user, session_family=family
    )

    if not settings.is_stateless:
        # Rotate first: if the Lua script finds old_jti already gone, a concurrent
        # request won the race or this is a reuse attack — reject before any DB write.
        if redis is not None:
            rotated = RedisRefreshStore(redis).rotate(
                old_jti, new_jti, _REFRESH_TTL_SECONDS
            )
            if not rotated:
                if _m and _m.token_refresh_total:
                    _m.token_refresh_total.labels(result="revoked").inc()
                if _m and _m.session_integrity_denial_total:
                    _m.session_integrity_denial_total.labels(
                        trigger="reuse_detected"
                    ).inc()
                logger.critical(
                    "event=session.integrity_denial trigger=reuse_detected "
                    "user_id=%s old_jti=%s attacker_ip=%s ts=%s",
                    str(user_id),
                    old_jti,
                    ip,
                    _now_iso(),
                )
                # Reuse confirmed — invalidate every session for this user so the
                # attacker's already-rotated tokens also stop working.
                SessionController.revoke_all_user_sessions(session, str(user_id), redis)
                response.delete_cookie(key="refresh_token")
                raise HTTPException(
                    status_code=401,
                    detail="Token reuse detected. All sessions revoked. Please log in again.",
                )
        AuthController.create_auth_session(
            session=session,
            owner=owner,
            jti=new_jti,
            refresh_token=new_refresh_token,
            session_family=family,
        )

    if _m and _m.token_refresh_total:
        _m.token_refresh_total.labels(result="success").inc()

    response.set_cookie(
        key="refresh_token",
        value=new_refresh_token,
        httponly=True,
        secure=_SECURE_COOKIE,
        samesite="strict",
        max_age=settings.REFRESH_TOKEN_COOKIE_EXPIRE_SECONDS,
    )
    return Token(access_token=access_token)


@router.post("/logout/", response_model=ResponseMessage)
def logout(
    response: Response,
    session: SessionDep,
    token: TokenDep,
    refresh_token: Annotated[Optional[str], Cookie(alias="refresh_token")] = None,
) -> ResponseMessage:
    """End the caller's own session family, and clear the cookie when it is theirs.

    Both credentials are decoded before anything is revoked (S1D, ``N91``,
    ``N100``). The access token proves the caller's subject and family; in
    ``stateful``/``hybrid`` that family's session row is deleted whatever its
    current JTI (a refresh that raced this logout cannot keep it alive), and
    its JTIs are blacklisted and dropped from the refresh allowlist through
    the durable outbox. A cookie that names another subject or another family
    belongs to a newer session: it is neither revoked nor cleared. See
    :mod:`auth_user_service.services.logout`.
    """
    _m = _get_metrics()

    plan = plan_logout(_presented_access(token), _presented_refresh(refresh_token))
    try:
        LogoutController.logout(session, plan)
    except Exception:  # noqa: BLE001
        session.rollback()
        logger.exception("Could not end the session family on logout.")
        if _m and _m.revocation_failure_total:
            _m.revocation_failure_total.labels(operation="db_session").inc()
        _mode = settings.effective_failure_mode("session_write")
        if _m and _m.degraded_decision_total:
            _m.degraded_decision_total.labels(
                control="session_write", mode=_mode, reason="revocation_failed"
            ).inc()
        if _mode == "fail_closed":
            raise HTTPException(
                status_code=503,
                detail="Logout failed: session could not be fully revoked. Please try again.",
            )

    if _m and _m.logout_total:
        _m.logout_total.inc()

    if plan.clear_cookie:
        response.delete_cookie(key="refresh_token")
    return ResponseMessage(success=True, msg="Logged out successfully")


@router.post("/test-token/", response_model=UserPublic)
def test_token(current_user: CurrentUser) -> Any:
    """Return the current user — use to verify a valid access token."""
    return current_user
