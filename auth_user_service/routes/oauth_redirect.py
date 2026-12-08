"""The OAuth redirect-target policy and PKCE checks, for every provider (C4).

A sign-in starts with the client's ``redirect_target`` (where the one-time
code is sent back) and its PKCE ``code_challenge``; the exchange later proves
the verifier. These checks are identical for every provider and hold no state,
so they live apart from the routes (:mod:`auth_user_service.routes.oauth`),
which pass in their settings.
"""

import base64
import hashlib
import hmac
import re
from typing import NoReturn, Protocol
from urllib.parse import urlparse

from fastapi import HTTPException

# RFC 7636 §4.1 code_challenge (S256, base64url, 43-128 chars).
CHALLENGE_RE = re.compile(r"[A-Za-z0-9\-_]{43,128}")
# RFC 7636 §4.1 code_verifier (unreserved chars, 43-128 chars).
VERIFIER_RE = re.compile(r"[A-Za-z0-9\-._~]{43,128}")
# Web origin schemes require explicit scheme and prefix allowlisting.
WEB_SCHEMES = {"http://", "https://"}
_EXTENSION_SCHEME = "chrome-extension://"
_MAX_REDIRECT_TARGET_LENGTH = 2048


class RedirectSettings(Protocol):
    """The settings the redirect policy reads."""

    OAUTH_ALLOWED_REDIRECT_SCHEMES: list[str]
    OAUTH_ALLOWED_REDIRECT_PREFIXES: list[str]


def build_cors_origin_regex(schemes: list[str]) -> str | None:
    """Build a CORSMiddleware-compatible regex from scheme list (chrome-extension only)."""
    if not schemes:
        return None
    parts = []
    for s in schemes:
        if s == _EXTENSION_SCHEME:
            parts.append(r"chrome-extension://[a-z]{32}")
        else:
            return None
    return f"^(?:{'|'.join(parts)})$"


def verify_pkce(verifier: str, challenge: str) -> bool:
    """Return True if S256 PKCE verifier matches challenge.

    Uses hmac.compare_digest for constant-time comparison so timing cannot
    distinguish a wrong verifier from other failure modes.
    """
    digest = hashlib.sha256(verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return hmac.compare_digest(computed, challenge)


def _refuse(detail: str) -> NoReturn:
    raise HTTPException(status_code=400, detail=detail)


def _is_production(config: object) -> bool:
    """Whether the issuer runs as production (``production``/``staging`` or strict)."""
    environment = getattr(config, "ENVIRONMENT", "local")
    if not isinstance(environment, str):
        environment = "local"
    strict_raw = getattr(config, "STRICT_PRODUCTION_MODE", False)
    strict = strict_raw is True or strict_raw == "true"
    return environment in {"production", "staging"} or strict


def _check_web_target(
    scheme: str, hostname: str | None, prefixes: list[str], production: bool
) -> None:
    """An ``http(s)`` target needs pinned prefixes; ``http`` is local-only."""
    if not prefixes:
        _refuse("web redirect targets require OAUTH_ALLOWED_REDIRECT_PREFIXES.")
    if scheme != "http://":
        return
    if not is_safe_http_redirect(hostname):
        _refuse("http redirect targets are limited to localhost.")
    if production:
        _refuse("http redirect targets are not allowed in production.")


def _check_pinned(
    redirect_target: str, scheme: str, prefixes: list[str], production: bool
) -> None:
    """Refuse an unpinned production extension target, or one outside the pins."""
    if scheme == _EXTENSION_SCHEME and not prefixes and production:
        _refuse(
            "chrome-extension redirect targets require OAUTH_ALLOWED_REDIRECT_PREFIXES "
            "in production (set exact extension IDs to prevent open redirect)."
        )
    if prefixes and not uri_prefix_match_any(redirect_target, prefixes):
        _refuse("redirect_target not in allowed prefixes.")


def validate_redirect_target(redirect_target: str, config: RedirectSettings) -> None:
    """Validate redirect_target string, scheme, and prefix restrictions.

    Raises:
        fastapi.HTTPException: ``400`` naming the first rule the target breaks.
    """
    if not redirect_target:
        _refuse("redirect_target is required.")
    if len(redirect_target) > _MAX_REDIRECT_TARGET_LENGTH:
        _refuse("redirect_target too long.")

    parsed = urlparse(redirect_target)
    scheme = f"{parsed.scheme}://"
    if not parsed.netloc:
        _refuse("redirect_target must include a host.")
    if scheme not in config.OAUTH_ALLOWED_REDIRECT_SCHEMES:
        _refuse("redirect_target scheme not allowed.")

    prefixes = config.OAUTH_ALLOWED_REDIRECT_PREFIXES
    production = _is_production(config)
    if scheme in WEB_SCHEMES:
        _check_web_target(scheme, parsed.hostname, prefixes, production)
    _check_pinned(redirect_target, scheme, prefixes, production)


def is_safe_http_redirect(hostname: str | None) -> bool:
    """Return True when an HTTP redirect host is local development only."""
    if hostname is None:  # pragma: no cover
        # Defensive: validate_redirect_target already rejects an empty
        # netloc before this helper runs, so a None hostname is unreachable
        # through the current call chain (3A-2).
        return False
    return hostname.lower() in {"localhost", "127.0.0.1", "::1"}


def uri_prefix_match_any(target: str, prefixes: list[str]) -> bool:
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
