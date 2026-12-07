"""Google OAuth2 native-app bridge — JSON-only endpoints.

Two endpoints:
  GET  /google-api/login-url/  — initiate OAuth, returns Google auth URL
  POST /google-api/exchange/   — one-time auth code exchange for tokens
"""

import base64
import hashlib
import hmac
import json
import logging
import re
import uuid as _uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field
from urllib.parse import urlparse

from auth_user_service.core.client import (
    AuthCodeStore,
    ExchangeRateLimiter,
    OAuthSessionStore,
)
from auth_user_service.core.client_ip import resolve_client_ip
from auth_user_service.core.config import settings
from auth_user_service.core.deps import get_redis_client
from auth_user_service.services.auth import AuthController
from auth_sdk_m8.observability.metrics import get as _get_metrics

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/google-api", tags=["google-api"])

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
# The Google sign-in cookies, with the attributes the callback used to set.
_SECURE_COOKIE = settings.ENVIRONMENT != "local"
_ACCESS_COOKIE_MAX_AGE = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
_REFRESH_COOKIE_MAX_AGE = settings.REFRESH_TOKEN_COOKIE_EXPIRE_SECONDS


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


def _build_session_payload(
    pkce_verifier: str, redirect_target: str, code_challenge: str
) -> str:
    """Serialise OAuth session payload and guard against oversized values."""
    payload = json.dumps(
        {
            "pkce_verifier": pkce_verifier,
            "redirect_target": redirect_target,
            "code_challenge": code_challenge,
            "created_at": int(datetime.now(timezone.utc).timestamp()),
            "flow": "google",
        }
    )
    if len(payload) > _SESSION_PAYLOAD_MAX:
        raise HTTPException(status_code=400, detail="Session payload too large.")
    return payload


@router.get("/login-url/")
async def get_google_login_url(
    redirect_target: str = "",
    code_challenge: str = "",
) -> dict[str, str]:
    """Return a Google OAuth2 authorization URL for the native-app flow.

    The caller must supply a ``redirect_target`` (URI where the browser will be
    redirected after Google consent) and a ``code_challenge`` (extension-side
    S256 PKCE challenge).  The backend stores a unified session payload under
    the OAuth ``state`` key and returns the Google auth URL.

    Security:
    - ``redirect_target`` scheme must be in ``OAUTH_ALLOWED_REDIRECT_SCHEMES``.
    - Web schemes (``http://`` or ``https://``) require
      ``OAUTH_ALLOWED_REDIRECT_PREFIXES`` to pin trusted callback origins.
    - Plain HTTP is limited to localhost and is rejected in production/staging.
    """
    _validate_redirect_target(redirect_target)
    if not code_challenge:
        raise HTTPException(status_code=400, detail="code_challenge is required.")
    if not _CHALLENGE_RE.fullmatch(code_challenge):
        raise HTTPException(status_code=400, detail="code_challenge format invalid.")

    # Fixed config URI only (S1): an empty value used to be sent as no
    # redirect_uri at all. Startup refuses Google credentials without it.
    callback_uri = settings.GOOGLE_OAUTH_REDIRECT_URI
    if not callback_uri:
        raise HTTPException(status_code=503, detail="Google OAuth is not configured.")

    redis = get_redis_client()
    if redis is None:
        raise HTTPException(status_code=503, detail="Cache service unavailable.")

    url, state, pkce_verifier = AuthController.get_google_login_url(
        redirect_uri=callback_uri
    )

    session_payload = _build_session_payload(
        pkce_verifier, redirect_target, code_challenge
    )
    OAuthSessionStore(redis).store(state, session_payload)
    return {"url": url}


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


class ExchangeRequest(BaseModel):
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


def _set_google_cookies(response: Response, payload: dict) -> None:
    """Set the ``access_token`` and ``refresh_token`` cookies of a Google login.

    Google sign-in sets its cookies here, on the exchange's response, and not
    on the callback's top-level redirect (S1F, ``N97``): the exchange is a
    request the client orders with its other cookie-changing requests. A
    payload stored by an earlier version carries no refresh token (its
    callback already set the cookie), so only what is present is set.
    """
    access_token = payload.get("access_token")
    if isinstance(access_token, str) and access_token:
        response.set_cookie(
            key="access_token",
            value=access_token,
            httponly=True,
            secure=_SECURE_COOKIE,
            samesite="lax",
            max_age=_ACCESS_COOKIE_MAX_AGE,
        )
    refresh_token = payload.get("refresh_token")
    if isinstance(refresh_token, str) and refresh_token:
        response.set_cookie(
            key="refresh_token",
            value=refresh_token,
            httponly=True,
            secure=_SECURE_COOKIE,
            samesite="lax",
            max_age=_REFRESH_COOKIE_MAX_AGE,
        )


@router.post("/exchange/")
async def exchange_auth_code(
    request: Request,
    body: ExchangeRequest,
    response: Response,
) -> dict:
    """Exchange a one-time auth code for tokens, and set the session cookies.

    The ``code`` was delivered via URL fragment to the extension's
    ``redirect_target`` after a successful Google OAuth callback.  This
    endpoint atomically pops the code from Redis (GETDEL) and verifies the
    extension-supplied PKCE ``code_verifier`` against the challenge that was
    bound to the code at login-initiation time. Only then does it set the
    ``access_token`` and ``refresh_token`` cookies (S1F); the body is the
    payload without its challenge and refresh token. It touches no database.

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

    _set_google_cookies(response, payload)
    _inc_exchange_metric("success")
    return {k: v for k, v in payload.items() if k not in _PAYLOAD_PRIVATE_FIELDS}


def _inc_exchange_metric(result: str) -> None:
    m = _get_metrics()
    if m and m.auth_code_exchange_total:
        m.auth_code_exchange_total.labels(result=result).inc()
