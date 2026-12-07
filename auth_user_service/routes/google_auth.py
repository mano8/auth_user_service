"""Google OAuth2 callback — native-app auth code bridge."""

import json
import logging
import uuid as _uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import NoReturn, Optional

from anyio import to_thread
from httpx import HTTPError as HTTPXError
from fastapi import APIRouter, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import SecretStr
from sqlmodel import Session

from auth_user_service.services.auth import AuthController
from auth_user_service.core.session_claims import new_session_family
from auth_user_service.db_models.users import User
from auth_user_service.core.deps import SessionDep
from auth_user_service.services.actor_lock import LockedOwner, lock_session_owner
from auth_user_service.services.client_sessions import SessionController
from auth_user_service.services.google_identity import (
    GoogleIdentityController,
    GoogleLoginRefusal,
    GoogleLoginRefused,
)
from auth_user_service.services.oauth import OAuthController
from auth_user_service.schemas.google import OAuthGoogleToken
from auth_user_service.core.client import (
    AuthCodeStore,
    OAuthSessionStore,
    RedisRefreshStore,
)
from auth_user_service.core.deps import get_redis_client
from auth_user_service.core.config import settings
from auth_sdk_m8.observability.metrics import get as _get_metrics
from auth_sdk_m8.utils.profile import normalize_profile_fields

from auth_sdk_m8.schemas.auth import ExternalTokensData

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/google-auth", tags=["google-auth"])

_REFRESH_TTL_SECONDS = settings.REFRESH_TOKEN_EXPIRE_MINUTES * 60

# A plain-http avatar URL is kept only on a local development issuer, as a
# plain-http Google redirect URI is (S1FA).
_ALLOW_HTTP_AVATAR = settings.ENVIRONMENT == "local"

# One detail for every identity/account-state refusal (S1): the response never
# says which rule fired, so it cannot be used to learn whether an email holds a
# password account, a different Google identity, or a disabled account. The
# reason is recorded server-side only (log + bounded metric label).
_REFUSAL_DETAIL = "Google sign-in could not be completed for this account."


# The one code a failed Google sign-in hands back to the client (N21). It names
# no reason, for the same reason the refusal detail does not.
_AUTH_ERROR_CODE = "google_signin_failed"


def _failure_redirect(redirect_target: str) -> RedirectResponse:
    """Send the browser back to its trusted target with the generic error code."""
    return RedirectResponse(
        url=f"{redirect_target}#auth_error={_AUTH_ERROR_CODE}", status_code=303
    )


def _get_oauth_session(redis: object, state: str) -> dict:
    """Retrieve and parse the OAuth session; raises 400 if missing/expired."""
    raw_session = OAuthSessionStore(redis).get(state)  # type: ignore[arg-type]
    if not raw_session:
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired state parameter",
        )
    return json.loads(raw_session)


def _refuse(refusal: GoogleLoginRefused) -> NoReturn:
    """Audit and count *refusal*, then answer with the one generic ``400``.

    The reason is logged with the matched account id only — never the asserted
    email, the Google ``sub``, or a token — and counted under a bounded metric
    label.
    """
    logger.warning(
        "event=google_login.refused reason=%s user_id=%s",
        refusal.reason.value,
        refusal.user_id if refusal.user_id is not None else "-",
    )
    _inc_oauth_metric(f"refused_{refusal.reason.value}")
    raise HTTPException(status_code=400, detail=_REFUSAL_DETAIL) from None


def _resolve_google_user(session: Session, oauth_token: OAuthGoogleToken) -> User:
    """Return the account this Google identity may enter, or refuse generically.

    Binding rules live in :class:`GoogleIdentityController` (S1); every refusal
    is answered with the same ``400``.
    """
    try:
        return GoogleIdentityController.resolve(session, oauth_token)
    except GoogleLoginRefused as refusal:
        _refuse(refusal)


def _lock_google_owner(
    session: Session, user_id: _uuid.UUID, subject: str
) -> LockedOwner:
    """Lock the resolved account's row and re-check its binding there (S1F).

    The resolution read without a lock, so the account may have been deleted,
    rebound, deactivated, or blocked since. The read-only transaction is
    restarted first, so on MySQL/MariaDB the lock sees what committed meanwhile.
    """
    owner = lock_session_owner(session, user_id, from_new_snapshot=True)
    try:
        if owner is None:
            raise GoogleLoginRefused(GoogleLoginRefusal.ACCOUNT_CHANGED, user_id)
        GoogleIdentityController.confirm_locked(session, owner.user, subject)
    except GoogleLoginRefused as refusal:
        session.rollback()
        _refuse(refusal)
    return owner


def _success_redirect(redirect_target: str, auth_code: str) -> RedirectResponse:
    """Send the browser back with the one-time code — and **no** cookie (S1F).

    The tokens reach the browser only through ``/google-api/exchange/``, which
    sets the cookies on its own response, inside the client's ordered lane
    (``N97``). A cookie set on this top-level redirect would land outside it.
    """
    return RedirectResponse(url=f"{redirect_target}#auth_code={auth_code}")


def _inc_oauth_metric(result: str) -> None:
    """Increment oauth_attempts_total counter for the Google provider."""
    _m = _get_metrics()
    if _m and _m.oauth_attempts_total:
        _m.oauth_attempts_total.labels(provider="google", result=result).inc()


@dataclass(frozen=True)
class GoogleLogin:
    """What the locked section hands back to the event loop."""

    access_token: str
    refresh_token: str
    jti: str
    full_name: Optional[str]
    email: Optional[str]
    avatar: Optional[str]


def _build_auth_code_payload(
    login: GoogleLogin,
    access_delta: timedelta,
    code_challenge: str,
) -> tuple[str, str]:
    """Return (auth_code UUID, JSON payload) for the one-time auth code bridge.

    The payload carries the refresh token as well (S1F): the exchange pops it,
    sets both cookies, and strips it from the response body, as it strips the
    ``code_challenge``.

    The ``user`` object comes only from the SDK's provider-neutral
    :func:`~auth_sdk_m8.utils.profile.normalize_profile_fields` (S1FA, N131):
    each field is a value the client's exchange schema accepts, or ``null``,
    never ``""``. A missing name or avatar is ``null``; an avatar that is not
    an absolute ``https`` URL (``http`` too under ``ENVIRONMENT=local``) of at
    most 255 characters is ``null``, never truncated; a missing email raises
    before the code is stored.
    """
    profile = normalize_profile_fields(
        login.full_name,
        login.email,
        login.avatar,
        allow_http=_ALLOW_HTTP_AVATAR,
    )
    expires_at_ms = int((datetime.now(timezone.utc) + access_delta).timestamp() * 1000)
    auth_code = str(_uuid.uuid4())
    auth_payload = json.dumps(
        {
            "version": 1,
            "auth_provider": "google",
            "access_token": login.access_token,
            "refresh_token": login.refresh_token,
            "expires_at": expires_at_ms,
            "user": {
                "name": profile.name,
                "email": profile.email,
                "avatar": profile.avatar,
            },
            "code_challenge": code_challenge,
        }
    )
    return auth_code, auth_payload


def _open_google_session(
    session: Session, oauth_token: OAuthGoogleToken
) -> GoogleLogin:
    """Resolve the account, lock it, mint, and write its session; commit.

    Synchronous on purpose: the route runs it in a worker thread
    (:func:`anyio.to_thread.run_sync`), so a row-lock wait never blocks the
    event loop. Identity and account state are settled, and then re-checked
    under the owner's row lock, before anything is minted (S1, S1F). The lock
    orders this login with refresh, logout, and every revocation (``N98``).
    """
    user = _resolve_google_user(session, oauth_token)
    owner = _lock_google_owner(session, user.id, oauth_token.user_id)
    locked = owner.user
    # Each login starts a new session family (S1D); stateless keeps none.
    family = None if settings.is_stateless else new_session_family()
    access_token, refresh_token, jti = AuthController.create_auth_tokens(
        user=locked, session_family=family
    )
    login = GoogleLogin(
        access_token=access_token,
        refresh_token=refresh_token,
        jti=jti,
        full_name=locked.full_name,
        email=locked.email,
        avatar=locked.avatar,
    )
    SessionController.purge_expired_sessions(session, owner)
    AuthController.create_auth_session(
        session=session,
        owner=owner,
        jti=jti,
        refresh_token=refresh_token,
        session_family=family,
        external_token=ExternalTokensData(
            expires=oauth_token.expires_in,  # type: ignore[arg-type]
            access=SecretStr(oauth_token.access_token),  # type: ignore[arg-type]
            refresh=SecretStr(oauth_token.refresh_token),  # type: ignore[arg-type]
        ),
    )
    return login


async def _perform_oauth_exchange(
    session: SessionDep,
    redis: object,
    code: str,
    code_verifier: str,
    callback_uri: str,
    redirect_target: str,
    code_challenge: str,
    state: str,
) -> RedirectResponse:
    """Exchange Google auth code for tokens, store auth_code, return redirect."""
    oauth_token = await OAuthController.get_google_access_token(
        code=code,
        code_verifier=code_verifier,
        redirect_uri=callback_uri,
    )
    login = await to_thread.run_sync(_open_google_session, session, oauth_token)
    if not settings.is_stateless:
        RedisRefreshStore(redis).register(login.jti, _REFRESH_TTL_SECONDS)  # type: ignore[arg-type]
    access_delta = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    auth_code, auth_payload = _build_auth_code_payload(
        login, access_delta, code_challenge
    )
    AuthCodeStore(redis).store(auth_code, auth_payload)  # type: ignore[arg-type]
    # Consume session only after auth_code is safely stored.
    OAuthSessionStore(redis).delete(state)  # type: ignore[arg-type]
    return _success_redirect(redirect_target, auth_code)


@router.get("/oauth-callback/")
async def google_auth_callback(
    session: SessionDep,
    code: str,
    state: str,
):
    """Handle Google OAuth2 callback: exchange code → issue auth_code → redirect extension.

    CSRF check: OAuthSessionStore.get(state) returning None is the CSRF guard.
    Uses get()+delete() NOT GETDEL — transient failures don't destroy the session.
    Delivers auth_code via URL fragment (#auth_code=) to avoid server/proxy logging.
    """
    # Fixed config URI only — never derived from the request, whose Host is
    # client-controlled (S1). Startup already refuses Google credentials without
    # it; this keeps the route fail-closed on its own.
    callback_uri = settings.GOOGLE_OAUTH_REDIRECT_URI
    if not callback_uri:
        raise HTTPException(status_code=503, detail="Google OAuth is not configured.")

    try:
        redis = get_redis_client()
        if redis is None:
            raise HTTPException(
                status_code=503,
                detail="Cache service unavailable. Cannot complete OAuth flow.",
            )
        oauth_session = _get_oauth_session(redis, state)
        code_verifier: str = oauth_session.get("pkce_verifier", "")
        redirect_target: str = oauth_session.get("redirect_target", "")
        code_challenge: str = oauth_session.get("code_challenge", "")
    except HTTPException:
        raise
    except Exception as ex:
        logger.error("OAuth session lookup failed: %s", ex)
        raise HTTPException(400, "Invalid state parameter") from ex

    try:
        response = await _exchange_or_raise(
            session,
            redis,
            code,
            code_verifier,
            callback_uri,
            redirect_target,
            code_challenge,
            state,
        )
    except HTTPException:
        # This is a top-level navigation from Google: when the OAuth session
        # names a target (it passed the redirect policy when it was stored),
        # send the browser back to it with one generic code instead of leaving
        # it on a JSON page of the API origin (S1A, N21). The failure itself was
        # already logged and counted.
        if not redirect_target:
            raise
        return _failure_redirect(redirect_target)
    _inc_oauth_metric("success")
    return response


async def _exchange_or_raise(
    session: SessionDep,
    redis: object,
    code: str,
    code_verifier: str,
    callback_uri: str,
    redirect_target: str,
    code_challenge: str,
    state: str,
) -> RedirectResponse:
    """Run the exchange, turning every failure into a generic ``HTTPException``."""
    try:
        return await _perform_oauth_exchange(
            session,
            redis,
            code,
            code_verifier,
            callback_uri,
            redirect_target,
            code_challenge,
            state,
        )
    except HTTPXError as ex:
        # Only the exception type is logged; the step name is an argument so
        # that the format string names no credential (static analysis).
        logger.error("Google %s failed: %s", "token exchange", type(ex).__name__)
        _inc_oauth_metric("failed")
        raise HTTPException(
            status_code=400, detail="Token exchange with Google failed."
        ) from ex
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Unexpected error during Google OAuth callback")
        _inc_oauth_metric("failed")
        raise HTTPException(status_code=500, detail="Authentication error.") from ex
