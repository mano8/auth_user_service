"""Issuer session claims carried in access and refresh tokens (S1D).

Two claims bind a token to the account state it was issued from:

- ``gen`` — the owner's ``auth_generation`` at issuance. A refresh whose
  ``gen`` differs from the owner's current generation is refused in every
  ``TOKEN_MODE`` (``N70``), and in ``stateless`` mode the sensitive routes
  compare it with the owner's current generation, because no session row
  exists there.
- ``sid`` — the session family: random at each login, kept on every
  rotation. Logout ends the family of the presented credential whatever its
  current JTI, so a refresh that raced it cannot leave a live session
  (``N91``). ``stateless`` keeps no family, so its tokens carry no ``sid``.

Token creation is issuer code (:mod:`auth_user_service.core.security`). The
SDK payload models set no ``extra`` policy, so consumers ignore both claims.

The SDK validators return typed payloads without these claims. They are read
here from a token that the caller **has already verified** with the SDK
validator in the same request: :func:`read_session_claims` decodes the payload
segment of those same bytes and never verifies anything itself. A malformed
claim reads as absent, and every caller treats an absent claim as the stricter
case.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
from dataclasses import dataclass
from typing import Final, Optional

#: Claim names. Short, like the registered JWT claims beside them.
GEN_CLAIM: Final[str] = "gen"
SID_CLAIM: Final[str] = "sid"

#: Bytes of entropy in a new session family (``token_urlsafe`` → 32 chars).
_FAMILY_BYTES: Final[int] = 24
#: Accepted family shape: URL-safe base64, as minted here, bounded by the
#: ``client_session.session_family`` column (64).
_FAMILY_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


@dataclass(frozen=True)
class SessionClaims:
    """The issuer claims one token carries; ``None`` when absent or malformed."""

    jti: Optional[str] = None
    gen: Optional[int] = None
    sid: Optional[str] = None

    def as_token_claims(self) -> dict[str, int | str]:
        """The ``gen``/``sid`` entries to embed in a new token (``jti`` excluded)."""
        claims: dict[str, int | str] = {}
        if self.gen is not None:
            claims[GEN_CLAIM] = self.gen
        if self.sid is not None:
            claims[SID_CLAIM] = self.sid
        return claims


def new_session_family() -> str:
    """A fresh random session family for a new login."""
    return secrets.token_urlsafe(_FAMILY_BYTES)


def _payload_segment(token: str) -> Optional[dict[str, object]]:
    """Decode the JSON payload segment of a compact JWS, or ``None``."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    segment = parts[1]
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        decoded = json.loads(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(decoded, dict):
        return None
    return decoded


def _generation(value: object) -> Optional[int]:
    """A positive integer generation, or ``None`` (``bool`` is not an int here)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _family(value: object) -> Optional[str]:
    """A well-formed session family, or ``None``."""
    if isinstance(value, str) and _FAMILY_PATTERN.fullmatch(value):
        return value
    return None


def _jti(value: object) -> Optional[str]:
    """A non-empty JTI string, or ``None``."""
    if isinstance(value, str) and value:
        return value
    return None


def read_session_claims(verified_token: str) -> SessionClaims:
    """Read ``jti``, ``gen`` and ``sid`` from a token the caller already verified.

    Never call this on a token that has not passed the SDK validator in the
    same request: it does not check the signature, the expiry, or the type.
    """
    payload = _payload_segment(verified_token)
    if payload is None:
        return SessionClaims()
    return SessionClaims(
        jti=_jti(payload.get("jti")),
        gen=_generation(payload.get(GEN_CLAIM)),
        sid=_family(payload.get(SID_CLAIM)),
    )
