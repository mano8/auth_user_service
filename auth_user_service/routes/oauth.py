"""Provider-neutral OAuth sign-in: login URL, callback, one-time code exchange (C4).

Routes (under ``API_PREFIX``):

- ``GET  /oauth/{provider}/login-url/`` — start a sign-in; returns the
  provider's authorization URL;
- ``GET  /oauth/{provider}/callback/`` and ``POST /oauth/{provider}/callback/``
  — the provider's redirect back; ``POST`` serves a provider that answers with
  ``response_mode=form_post`` (Apple), a cross-site ``POST`` that carries no
  cookie of ours;
- ``POST /oauth/exchange/`` — the client exchanges the one-time code (and its
  PKCE verifier) for its session. The stored payload names its provider.

``{provider}`` is resolved by the provider registry only: an id the issuer has
not configured is ``404``. The state, the provider's PKCE verifier, the
client's challenge and the remembered redirect target live server-side in
Redis, keyed by ``state`` (:class:`OAuthSessionStore`), so the callback needs no
cookie. Every identity rule is :class:`OAuthIdentityController`'s, identical
for every provider (S1).

The Google routes that predate this module (``/google-api/login-url/``,
``/google-api/exchange/``, ``/google-auth/oauth-callback/``) remain as
deprecated aliases with identical behaviour; they call the handlers below.
"""

import base64
import hashlib
import hmac
import json
import logging
import re
import uuid as _uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated, NoReturn, Optional
from urllib.parse import urlparse

from anyio import to_thread
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from httpx import HTTPError as HTTPXError
from pydantic import BaseModel, Field
from sqlmodel import Session

from auth_sdk_m8.observability.metrics import get as _get_metrics
from auth_sdk_m8.schemas.base import AuthProviderType
from auth_sdk_m8.utils.profile import normalize_profile_fields

from auth_user_service.core.client import (
    AuthCodeStore,
    ExchangeRateLimiter,
    OAuthSessionStore,
    RedisRefreshStore,
)
from auth_user_service.core.client_ip import resolve_client_ip
from auth_user_service.core.config import settings
from auth_user_service.core.deps import SessionDep, get_redis_client
from auth_user_service.core.session_claims import new_session_family
from auth_user_service.db_models.users import User
from auth_user_service.services.actor_lock import LockedOwner, lock_session_owner
from auth_user_service.services.auth import AuthController
from auth_user_service.services.client_sessions import SessionController
from auth_user_service.services.oauth_identity import (
    OAuthIdentityController,
    OAuthLoginRefusal,
    OAuthLoginRefused,
)
from auth_user_service.services.oauth_providers import (
    OAuthProviderAdapter,
    ProviderLogin,
    ProviderRegistry,
    get_provider_registry,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/oauth", tags=["oauth"])

RegistryDep = Annotated[ProviderRegistry, Depends(get_provider_registry)]

_GOOGLE = AuthProviderType.GOOGLE.value
_REFRESH_TTL_SECONDS = settings.REFRESH_TOKEN_EXPIRE_MINUTES * 60

# A plain-http avatar URL is kept only on a local development issuer, as a
# plain-http callback URI is (S1FA).
_ALLOW_HTTP_AVATAR = settings.ENVIRONMENT == "local"

# One detail for every identity/account-state refusal (S1): the response never
# says which rule fired, so it cannot be used to learn whether an email holds a
# password account, a different identity, or a disabled account. The reason is
# recorded server-side only (log + bounded metric label). Google's text is the
# one it always had.
_REFUSAL_DETAIL = "Google sign-in could not be completed for this account."

# The one code a failed sign-in hands back to the client (N21). It names no
# reason, for the same reason the refusal detail does not. Google keeps the
# code its clients already read; every other provider gets the neutral one.
_AUTH_ERROR_CODE = "google_signin_failed"
_OAUTH_AUTH_ERROR_CODE = "oauth_signin_failed"

# Bounds on what the provider's redirect may carry (SEC-VALIDATE-UNTRUSTED-INPUT).
_MAX_CODE_LENGTH = 4096
_MAX_STATE_LENGTH = 256

# RFC 7636 §4.1 code_challenge (S256, base64url, 43-128 chars).
_CHALLENGE_RE = re.compile(r"[A-Za-z0-9\-_]{43,128}")
# RFC 7636 §4.1 code_verifier (unreserved chars, 43-128 chars).
_VERIFIER_RE = re.compile(r"[A-Za-z0-9\-._~]{43,128}")
# Web origin schemes require explicit scheme and prefix allowlisting.
_WEB_SCHEMES = {"http://", "https://"}
# Maximum sizes for defensive payload caps. The auth-code payload carries the
# access and the refresh token (S1F), plus bounded user fields.
_SESSION_PAYLOAD_MAX = 4096
_AUTH_CODE_PAYLOAD_MAX = 16384
# The payload fields the response body never carries: the PKCE challenge, and
# the refresh token, which only reaches the browser as its HttpOnly cookie.
_PAYLOAD_PRIVATE_FIELDS = frozenset({"code_challenge", "refresh_token"})
# The sign-in cookie, with the attributes of a password login.
_SECURE_COOKIE = settings.ENVIRONMENT != "local"
_REFRESH_COOKIE_MAX_AGE = settings.REFRESH_TOKEN_COOKIE_EXPIRE_SECONDS


# ── provider resolution ──────────────────────────────────────────────────────


def _provider_label(provider: str) -> str:
    """Return the provider's name for a client-facing message (``Google``)."""
    return provider.capitalize()


def _refusal_detail(provider: str) -> str:
    """The one generic refusal detail of *provider*'s sign-in."""
    if provider == _GOOGLE:
        return _REFUSAL_DETAIL
    return (
        f"{_provider_label(provider)} sign-in could not be completed for this account."
    )


def _auth_error_code(provider: str) -> str:
    """The fragment code a failed sign-in of *provider* hands back."""
    return _AUTH_ERROR_CODE if provider == _GOOGLE else _OAUTH_AUTH_ERROR_CODE


def require_adapter(registry: ProviderRegistry, provider: str) -> OAuthProviderAdapter:
    """Return the enabled adapter for *provider*, or ``404``."""
    adapter = registry.get(provider)
    if adapter is None:
        raise HTTPException(status_code=404, detail="Unknown OAuth provider.")
    return adapter


def require_google(registry: ProviderRegistry) -> OAuthProviderAdapter:
    """Return the Google adapter for the deprecated aliases, or their ``503``."""
    adapter = registry.get(_GOOGLE)
    if adapter is None:
        raise HTTPException(status_code=503, detail="Google OAuth is not configured.")
    return adapter


# ── login URL ────────────────────────────────────────────────────────────────


def _build_cors_origin_regex(schemes: list[str]) -> str | None:
    """Build a CORSMiddleware-compatible regex from scheme list (chrome-extension only)."""
    if not schemes:
        return None
    parts = []
    for s in schemes:
        if s == "chrome-extension://":
            parts.append(r"chrome-extension://[a-z]{32}")
        else:
            return None
    return f"^(?:{'|'.join(parts)})$"


def _verify_pkce(verifier: str, challenge: str) -> bool:
    """Return True if S256 PKCE verifier matches challenge.

    Uses hmac.compare_digest for constant-time comparison so timing cannot
    distinguish a wrong verifier from other failure modes.
    """
    digest = hashlib.sha256(verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return hmac.compare_digest(computed, challenge)


def _validate_redirect_target(redirect_target: str) -> None:
    """Validate redirect_target string, scheme, and prefix restrictions."""
    if not redirect_target:
        raise HTTPException(status_code=400, detail="redirect_target is required.")
    if len(redirect_target) > 2048:
        raise HTTPException(status_code=400, detail="redirect_target too long.")

    parsed = urlparse(redirect_target)
    scheme = f"{parsed.scheme}://"

    if not parsed.netloc:
        raise HTTPException(
            status_code=400, detail="redirect_target must include a host."
        )
    if scheme not in settings.OAUTH_ALLOWED_REDIRECT_SCHEMES:
        raise HTTPException(
            status_code=400, detail="redirect_target scheme not allowed."
        )
    environment = getattr(settings, "ENVIRONMENT", "local")
    if not isinstance(environment, str):
        environment = "local"
    strict_raw = getattr(settings, "STRICT_PRODUCTION_MODE", False)
    strict = strict_raw is True or strict_raw == "true"
    _is_prod = environment in {"production", "staging"} or strict

    if scheme in _WEB_SCHEMES:
        if not settings.OAUTH_ALLOWED_REDIRECT_PREFIXES:
            raise HTTPException(
                status_code=400,
                detail=(
                    "web redirect targets require OAUTH_ALLOWED_REDIRECT_PREFIXES."
                ),
            )
        if scheme == "http://" and not _is_safe_http_redirect(parsed.hostname):
            raise HTTPException(
                status_code=400,
                detail="http redirect targets are limited to localhost.",
            )
        if scheme == "http://" and _is_prod:
            raise HTTPException(
                status_code=400,
                detail="http redirect targets are not allowed in production.",
            )
    _ext_unpinned = (
        scheme == "chrome-extension://" and not settings.OAUTH_ALLOWED_REDIRECT_PREFIXES
    )
    if _ext_unpinned and _is_prod:
        raise HTTPException(
            status_code=400,
            detail=(
                "chrome-extension redirect targets require OAUTH_ALLOWED_REDIRECT_PREFIXES "
                "in production (set exact extension IDs to prevent open redirect)."
            ),
        )
    if settings.OAUTH_ALLOWED_REDIRECT_PREFIXES and not _uri_prefix_match_any(
        redirect_target, settings.OAUTH_ALLOWED_REDIRECT_PREFIXES
    ):
        raise HTTPException(
            status_code=400, detail="redirect_target not in allowed prefixes."
        )


def _is_safe_http_redirect(hostname: str | None) -> bool:
    """Return True when an HTTP redirect host is local development only."""
    if hostname is None:  # pragma: no cover
        # Defensive: _validate_redirect_target already rejects an empty
        # netloc before this helper runs, so a None hostname is unreachable
        # through the current call chain (3A-2).
        return False
    return hostname.lower() in {"localhost", "127.0.0.1", "::1"}


def _uri_prefix_match_any(target: str, prefixes: list[str]) -> bool:
    """Return True if *target* is under any of the given URI prefixes.

    Uses netloc equality (not startswith) to prevent crafted netloc bypass
    e.g. ``chrome-extension://abc123.evil.com/`` passing a raw-string prefix
    check against ``chrome-extension://abc123``.
    """
    t = urlparse(target)
    t_path = t.path if t.path.endswith("/") else t.path + "/"
    for prefix in prefixes:
        p = urlparse(prefix)
        p_path = p.path.rstrip("/") + "/"
        if t.scheme == p.scheme and t.netloc == p.netloc and t_path.startswith(p_path):
            return True
    return False


def _build_session_payload(
    pkce_verifier: str,
    redirect_target: str,
    code_challenge: str,
    provider: str = _GOOGLE,
) -> str:
    """Serialise the OAuth session payload and guard against oversized values.

    ``provider`` names the adapter that started the sign-in; the callback
    refuses a state started for another provider. ``flow`` carries the same
    id, the field earlier versions wrote.
    """
    payload = json.dumps(
        {
            "pkce_verifier": pkce_verifier,
            "redirect_target": redirect_target,
            "code_challenge": code_challenge,
            "created_at": int(datetime.now(timezone.utc).timestamp()),
            "flow": provider,
            "provider": provider,
        }
    )
    if len(payload) > _SESSION_PAYLOAD_MAX:
        raise HTTPException(status_code=400, detail="Session payload too large.")
    return payload


def start_login(
    adapter: OAuthProviderAdapter, redirect_target: str, code_challenge: str
) -> dict[str, str]:
    """Store a new OAuth session for *adapter* and return its authorization URL.

    The issuer generates the ``state`` and its own PKCE verifier for the
    provider; the client's ``code_challenge`` binds the one-time code to the
    client at the exchange.
    """
    _validate_redirect_target(redirect_target)
    if not code_challenge:
        raise HTTPException(status_code=400, detail="code_challenge is required.")
    if not _CHALLENGE_RE.fullmatch(code_challenge):
        raise HTTPException(status_code=400, detail="code_challenge format invalid.")

    redis = get_redis_client()
    if redis is None:
        raise HTTPException(status_code=503, detail="Cache service unavailable.")

    state = AuthController.create_state()
    pkce_verifier = AuthController.generate_code_verifier()
    url = adapter.login_url(
        state=state,
        code_challenge=AuthController.generate_code_challenge(pkce_verifier),
    )
    session_payload = _build_session_payload(
        pkce_verifier, redirect_target, code_challenge, adapter.provider_id
    )
    OAuthSessionStore(redis).store(state, session_payload)
    return {"url": url}


@router.get("/{provider}/login-url/")
async def get_oauth_login_url(
    provider: str,
    registry: RegistryDep,
    redirect_target: str = "",
    code_challenge: str = "",
) -> dict[str, str]:
    """Return *provider*'s OAuth2 authorization URL (PKCE, native-app flow).

    The caller supplies a ``redirect_target`` (where the browser returns after
    the provider's consent) and a ``code_challenge`` (its S256 PKCE challenge).

    Security:
    - ``redirect_target`` scheme must be in ``OAUTH_ALLOWED_REDIRECT_SCHEMES``.
    - Web schemes (``http://`` or ``https://``) require
      ``OAUTH_ALLOWED_REDIRECT_PREFIXES`` to pin trusted callback origins.
    - Plain HTTP is limited to localhost and is rejected in production/staging.
    - An id the issuer has not configured is ``404``.
    """
    adapter = require_adapter(registry, provider)
    return start_login(adapter, redirect_target, code_challenge)


# ── callback ─────────────────────────────────────────────────────────────────


def _failure_redirect(redirect_target: str, provider: str) -> RedirectResponse:
    """Send the browser back to its trusted target with the generic error code."""
    return RedirectResponse(
        url=f"{redirect_target}#auth_error={_auth_error_code(provider)}",
        status_code=303,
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


def _session_provider(oauth_session: dict) -> str:
    """Return the provider a stored OAuth session was started for.

    A session stored before ``C4`` names no provider; only Google existed.
    """
    provider = oauth_session.get("provider") or oauth_session.get("flow") or _GOOGLE
    return str(provider)


def _inc_oauth_metric(result: str, provider: str = _GOOGLE) -> None:
    """Increment ``oauth_attempts_total`` for *provider* (a registry id)."""
    _m = _get_metrics()
    if _m and _m.oauth_attempts_total:
        _m.oauth_attempts_total.labels(provider=provider, result=result).inc()


def _refuse(refusal: OAuthLoginRefused, provider: str = _GOOGLE) -> NoReturn:
    """Audit and count *refusal*, then answer with the one generic ``400``.

    The reason is logged with the matched account id only — never the asserted
    email, the provider subject, or a token — and counted under a bounded
    metric label.
    """
    logger.warning(
        "event=%s_login.refused reason=%s user_id=%s",
        provider,
        refusal.reason.value,
        refusal.user_id if refusal.user_id is not None else "-",
    )
    _inc_oauth_metric(f"refused_{refusal.reason.value}", provider)
    raise HTTPException(status_code=400, detail=_refusal_detail(provider)) from None


def _resolve_user(session: Session, login: ProviderLogin) -> User:
    """Return the account this identity may enter, or refuse generically.

    Binding rules live in :class:`OAuthIdentityController` (S1, C4); every
    refusal is answered with the same ``400``.
    """
    try:
        return OAuthIdentityController.resolve(session, login.identity)
    except OAuthLoginRefused as refusal:
        _refuse(refusal, login.identity.provider)


def _lock_owner(
    session: Session, user_id: _uuid.UUID, provider: str, subject: str
) -> LockedOwner:
    """Lock the resolved account's row and re-check its binding there (S1F).

    The resolution read without a lock, so the account may have been deleted,
    rebound, deactivated, or blocked since. The read-only transaction is
    restarted first, so on MySQL/MariaDB the lock sees what committed meanwhile.
    """
    owner = lock_session_owner(session, user_id, from_new_snapshot=True)
    try:
        if owner is None:
            raise OAuthLoginRefused(OAuthLoginRefusal.ACCOUNT_CHANGED, user_id)
        OAuthIdentityController.confirm_locked(session, owner.user, provider, subject)
    except OAuthLoginRefused as refusal:
        session.rollback()
        _refuse(refusal, provider)
    return owner


def _success_redirect(
    redirect_target: str, auth_code: str, status_code: int = 307
) -> RedirectResponse:
    """Send the browser back with the one-time code — and **no** cookie (S1F).

    The tokens reach the browser only through the exchange, which sets the
    cookies on its own response, inside the client's ordered lane (``N97``).
    A cookie set on this top-level redirect would land outside it.
    """
    return RedirectResponse(
        url=f"{redirect_target}#auth_code={auth_code}", status_code=status_code
    )


@dataclass(frozen=True)
class OAuthLogin:
    """What the locked section hands back to the event loop."""

    access_token: str
    refresh_token: str
    jti: str
    full_name: Optional[str]
    email: Optional[str]
    avatar: Optional[str]
    provider: str = _GOOGLE


def _build_auth_code_payload(
    login: OAuthLogin,
    access_delta: timedelta,
    code_challenge: str,
) -> tuple[str, str]:
    """Return (auth_code UUID, JSON payload) for the one-time auth code bridge.

    The payload carries the refresh token as well (S1F): the exchange pops it,
    sets both cookies, and strips it from the response body, as it strips the
    ``code_challenge``. ``auth_provider`` names the provider.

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
            "auth_provider": login.provider,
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


def _open_oauth_session(session: Session, provider_login: ProviderLogin) -> OAuthLogin:
    """Resolve the account, lock it, mint, and write its session; commit.

    Synchronous on purpose: the route runs it in a worker thread
    (:func:`anyio.to_thread.run_sync`), so a row-lock wait never blocks the
    event loop. Identity and account state are settled, and then re-checked
    under the owner's row lock, before anything is minted (S1, S1F). The lock
    orders this login with refresh, logout, and every revocation (``N98``).
    """
    identity = provider_login.identity
    user = _resolve_user(session, provider_login)
    # resolve() refused a missing subject before returning an account.
    assert identity.subject is not None  # nosec B101
    owner = _lock_owner(session, user.id, identity.provider, identity.subject)
    locked = owner.user
    # Each login starts a new session family (S1D); stateless keeps none.
    family = None if settings.is_stateless else new_session_family()
    access_token, refresh_token, jti = AuthController.create_auth_tokens(
        user=locked, session_family=family
    )
    login = OAuthLogin(
        access_token=access_token,
        refresh_token=refresh_token,
        jti=jti,
        full_name=locked.full_name,
        email=locked.email,
        avatar=locked.avatar,
        provider=identity.provider,
    )
    SessionController.purge_expired_sessions(session, owner)
    AuthController.create_auth_session(
        session=session,
        owner=owner,
        jti=jti,
        refresh_token=refresh_token,
        session_family=family,
        external_token=provider_login.tokens,
    )
    return login


@dataclass(frozen=True)
class _CallbackContext:
    """The stored OAuth session a callback continues."""

    code_verifier: str
    redirect_target: str
    code_challenge: str


async def _perform_oauth_exchange(
    session: SessionDep,
    redis: object,
    adapter: OAuthProviderAdapter,
    code: str,
    context: _CallbackContext,
    state: str,
    success_status: int = 307,
) -> RedirectResponse:
    """Exchange the provider's code, open the session, store the one-time code."""
    provider_login = await adapter.exchange(
        code=code, code_verifier=context.code_verifier
    )
    login = await to_thread.run_sync(_open_oauth_session, session, provider_login)
    if not settings.is_stateless:
        RedisRefreshStore(redis).register(login.jti, _REFRESH_TTL_SECONDS)  # type: ignore[arg-type]
    access_delta = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    auth_code, auth_payload = _build_auth_code_payload(
        login, access_delta, context.code_challenge
    )
    AuthCodeStore(redis).store(auth_code, auth_payload)  # type: ignore[arg-type]
    # Consume session only after auth_code is safely stored.
    OAuthSessionStore(redis).delete(state)  # type: ignore[arg-type]
    return _success_redirect(context.redirect_target, auth_code, success_status)


async def _exchange_or_raise(
    session: SessionDep,
    redis: object,
    adapter: OAuthProviderAdapter,
    code: str,
    context: _CallbackContext,
    state: str,
    success_status: int,
) -> RedirectResponse:
    """Run the exchange, turning every failure into a generic ``HTTPException``."""
    provider = adapter.provider_id
    try:
        return await _perform_oauth_exchange(
            session, redis, adapter, code, context, state, success_status
        )
    except HTTPXError as ex:
        # Only the exception type is logged; the step name is an argument so
        # that the format string names no credential (static analysis).
        logger.error(
            "%s %s failed: %s",
            _provider_label(provider),
            "token exchange",
            type(ex).__name__,
        )
        _inc_oauth_metric("failed", provider)
        raise HTTPException(
            status_code=400,
            detail=f"Token exchange with {_provider_label(provider)} failed.",
        ) from ex
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Unexpected error during %s OAuth callback", provider)
        _inc_oauth_metric("failed", provider)
        raise HTTPException(status_code=500, detail="Authentication error.") from ex


def _load_callback_context(
    provider: str, state: str
) -> tuple[object, _CallbackContext]:
    """Return the Redis client and the stored session *state* names, or raise.

    A state started for another provider is refused like an unknown one: a
    state never crosses providers.
    """
    try:
        redis = get_redis_client()
        if redis is None:
            raise HTTPException(
                status_code=503,
                detail="Cache service unavailable. Cannot complete OAuth flow.",
            )
        oauth_session = _get_oauth_session(redis, state)
        if _session_provider(oauth_session) != provider:
            raise HTTPException(
                status_code=400, detail="Invalid or expired state parameter"
            )
        context = _CallbackContext(
            code_verifier=oauth_session.get("pkce_verifier", ""),
            redirect_target=oauth_session.get("redirect_target", ""),
            code_challenge=oauth_session.get("code_challenge", ""),
        )
    except HTTPException:
        raise
    except Exception as ex:
        logger.error("OAuth session lookup failed: %s", type(ex).__name__)
        raise HTTPException(400, "Invalid state parameter") from ex
    return redis, context


async def complete_callback(
    session: SessionDep,
    adapter: OAuthProviderAdapter,
    code: str,
    state: str,
    *,
    success_status: int = 307,
) -> RedirectResponse:
    """Handle a provider's callback: exchange the code → store a one-time code → redirect.

    CSRF check: the stored OAuth session for ``state`` (single provider,
    10-minute TTL) is the guard. Uses get()+delete() NOT GETDEL — transient
    failures don't destroy the session. Delivers the one-time code via URL
    fragment (``#auth_code=``) to avoid server/proxy logging.
    """
    # Fixed config URI only — never derived from the request, whose Host is
    # client-controlled (S1). The registry holds no adapter without it.
    if not adapter.redirect_uri:
        raise HTTPException(
            status_code=503,
            detail=f"{_provider_label(adapter.provider_id)} OAuth is not configured.",
        )
    redis, context = _load_callback_context(adapter.provider_id, state)
    try:
        response = await _exchange_or_raise(
            session, redis, adapter, code, context, state, success_status
        )
    except HTTPException:
        # This is a top-level navigation from the provider: when the OAuth
        # session names a target (it passed the redirect policy when it was
        # stored), send the browser back to it with one generic code instead of
        # leaving it on a JSON page of the API origin (S1A, N21). The failure
        # itself was already logged and counted.
        if not context.redirect_target:
            raise
        return _failure_redirect(context.redirect_target, adapter.provider_id)
    _inc_oauth_metric("success", adapter.provider_id)
    return response


CodeQuery = Annotated[str, Query(min_length=1, max_length=_MAX_CODE_LENGTH)]
StateQuery = Annotated[str, Query(min_length=1, max_length=_MAX_STATE_LENGTH)]


@router.get("/{provider}/callback/")
async def oauth_callback(
    provider: str,
    registry: RegistryDep,
    session: SessionDep,
    code: CodeQuery,
    state: StateQuery,
) -> RedirectResponse:
    """The provider's redirect back (``GET``, the default response mode)."""
    adapter = require_adapter(registry, provider)
    return await complete_callback(session, adapter, code, state)


@router.post("/{provider}/callback/")
async def oauth_callback_form_post(
    provider: str,
    registry: RegistryDep,
    session: SessionDep,
    code: Annotated[str, Form(min_length=1, max_length=_MAX_CODE_LENGTH)],
    state: Annotated[str, Form(min_length=1, max_length=_MAX_STATE_LENGTH)],
) -> RedirectResponse:
    """The provider's redirect back as a cross-site form ``POST`` (``form_post``).

    It carries no cookie of ours, and needs none: the state, the verifier and
    the target are found server-side by ``state``. The answer is a ``303`` so
    the browser follows it with a ``GET``. Other form fields are ignored.
    """
    adapter = require_adapter(registry, provider)
    return await complete_callback(session, adapter, code, state, success_status=303)


# ── one-time code exchange ───────────────────────────────────────────────────


class ExchangeRequest(BaseModel):
    """Body of the one-time code exchange."""

    code: str
    code_verifier: str
    client_hint: str | None = Field(default=None, max_length=128)


def _check_exchange_origin(request: Request) -> None:
    """Opportunistic Origin check — not a security gate (PKCE is the control).

    Rejects unexpected origins when CORS scheme allowlist is explicitly
    configured.
    """
    origin = request.headers.get("origin", "")
    if not origin or not settings.CORS_ALLOWED_ORIGIN_SCHEMES:
        return
    cors_regex = _build_cors_origin_regex(settings.CORS_ALLOWED_ORIGIN_SCHEMES)
    if cors_regex and not re.fullmatch(cors_regex, origin):
        logger.warning("exchange: unexpected Origin header: %s", origin)
        raise HTTPException(status_code=400, detail="Origin not allowed.")


def _pop_auth_code_payload(redis: object, code: str) -> dict:
    """Pop auth code from store, validate size, parse JSON and return payload."""
    raw = AuthCodeStore(redis).pop(code)  # type: ignore[arg-type]
    if not raw:
        _inc_exchange_metric("expired_or_invalid")
        raise HTTPException(status_code=400, detail="Invalid or expired auth code.")
    if len(raw) > _AUTH_CODE_PAYLOAD_MAX:
        _inc_exchange_metric("expired_or_invalid")
        raise HTTPException(status_code=400, detail="Invalid or expired auth code.")
    return json.loads(raw)


def _set_session_cookies(response: Response, payload: dict) -> None:
    """Set the ``refresh_token`` cookie of an OAuth login.

    OAuth sign-in sets its cookie here, on the exchange's response, and not on
    the callback's top-level redirect (S1F, ``N97``): the exchange is a request
    the client orders with its other cookie-changing requests. The cookie
    carries the password login's attributes (``HttpOnly``,
    ``SameSite=Strict``, ``Secure`` outside ``local``): the exchange is a
    request of the client, not a cross-site navigation, so nothing needs
    ``Lax`` (S1G, ``N128``). The access token travels in the body only, as for
    a password login; no route reads an access-token cookie. A payload stored
    by an earlier version carries no refresh token (its callback already set
    the cookie), so it sets nothing.
    """
    refresh_token = payload.get("refresh_token")
    if isinstance(refresh_token, str) and refresh_token:
        response.set_cookie(
            key="refresh_token",
            value=refresh_token,
            httponly=True,
            secure=_SECURE_COOKIE,
            samesite="strict",
            max_age=_REFRESH_COOKIE_MAX_AGE,
        )


async def exchange_auth_code(
    request: Request,
    body: ExchangeRequest,
    response: Response,
) -> dict:
    """Exchange a one-time auth code for tokens, and set the session cookies.

    The ``code`` was delivered via URL fragment to the client's
    ``redirect_target`` after a successful callback of any provider. This
    endpoint atomically pops the code from Redis (GETDEL) and verifies the
    client-supplied PKCE ``code_verifier`` against the challenge that was bound
    to the code at login-initiation time. Only then does it set the
    ``refresh_token`` cookie (S1F, S1G); the body is the payload without its
    challenge and refresh token. It touches no database.

    Rate-limited to 10 requests/minute per client IP to prevent Redis
    amplification from probe traffic.
    """
    client_ip = resolve_client_ip(request)

    redis = get_redis_client()
    if redis is None:
        _inc_exchange_metric("redis_unavailable")
        raise HTTPException(status_code=503, detail="Cache service unavailable.")

    if not ExchangeRateLimiter(redis).is_allowed(client_ip):
        raise HTTPException(status_code=429, detail="Too many requests.")

    if not _VERIFIER_RE.fullmatch(body.code_verifier):
        raise HTTPException(status_code=400, detail="code_verifier format invalid.")

    try:
        _uuid.UUID(body.code)
    except ValueError:
        _inc_exchange_metric("expired_or_invalid")
        raise HTTPException(status_code=400, detail="Invalid or expired auth code.")

    _check_exchange_origin(request)

    payload = _pop_auth_code_payload(redis, body.code)

    if not _verify_pkce(body.code_verifier, payload.get("code_challenge", "")):
        _inc_exchange_metric("pkce_failed")
        raise HTTPException(status_code=400, detail="PKCE verification failed.")

    if body.client_hint:
        logger.debug("exchange: client_hint=%s", body.client_hint)

    _set_session_cookies(response, payload)
    _inc_exchange_metric("success")
    return {k: v for k, v in payload.items() if k not in _PAYLOAD_PRIVATE_FIELDS}


router.add_api_route("/exchange/", exchange_auth_code, methods=["POST"])


def _inc_exchange_metric(result: str) -> None:
    m = _get_metrics()
    if m and m.auth_code_exchange_total:
        m.auth_code_exchange_total.labels(result=result).inc()
