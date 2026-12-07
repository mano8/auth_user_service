"""Re-authentication throttle for authenticated ``current_password`` checks (S1B).

A stolen session must not turn the email change (``PATCH /profile/update/me/``)
or the password change (``PATCH /profile/me/password/``) into a password oracle
at hash speed. Both services take a :class:`ReauthGate` and call
:meth:`ReauthGate.charge` immediately **before** the constant-work hash
verification, and :meth:`ReauthGate.succeeded` right after a verified password.
The gate is a required argument, so no caller can verify a ``current_password``
without being throttled.

:class:`RedisReauthGate` is the production gate: it pre-charges the per-actor
and per-IP windows of :class:`~auth_user_service.core.client.ReauthRateLimiter`
in one atomic call. Over either limit it raises :class:`ReauthRateLimited`
(``429``) and no hash is computed. With Redis down it follows
``effective_failure_mode("rate_limit")``, like the login limiter: fail-closed
raises :class:`ReauthUnavailable` (``503``), fail-open lets the check run.
"""

import logging
from datetime import datetime, timezone
from typing import Optional, Protocol

from redis import Redis

from auth_sdk_m8.observability.metrics import get as _get_metrics

from auth_user_service.core.client import ReauthRateLimiter
from auth_user_service.core.config import settings

logger = logging.getLogger(__name__)

#: The ``429`` detail of both routes.
REAUTH_RATE_LIMITED_DETAIL = (
    "Too many password confirmation attempts. Try again in 15 minutes."
)
#: The ``503`` detail when the throttle cannot be enforced (fail-closed).
REAUTH_UNAVAILABLE_DETAIL = "Rate limiting service temporarily unavailable"


class ReauthThrottleError(Exception):
    """Base class for a refused re-authentication attempt. Nothing is verified."""


class ReauthRateLimited(ReauthThrottleError):
    """The actor or the client IP is over its window. Mapped to ``429``."""


class ReauthUnavailable(ReauthThrottleError):
    """Redis is down and ``rate_limit`` fails closed. Mapped to ``503``."""


class ReauthGate(Protocol):
    """What a service needs around one ``current_password`` verification."""

    def charge(self) -> None:
        """Count one attempt before hashing; raise when it is refused."""

    def succeeded(self) -> None:
        """Record a verified password (resets the per-actor window)."""


class RedisReauthGate:
    """The production :class:`ReauthGate`, keyed by the actor and the client IP."""

    def __init__(self, redis: Optional[Redis], *, user_id: object, ip: str) -> None:
        self._redis = redis
        self._user_id = str(user_id)
        self._ip = ip

    def charge(self) -> None:
        """Pre-charge both windows; raise before any hash when refused."""
        if self._redis is None:
            mode = settings.effective_failure_mode("rate_limit")
            metrics = _get_metrics()
            if metrics and metrics.degraded_decision_total:
                metrics.degraded_decision_total.labels(
                    control="rate_limit", mode=mode, reason="redis_unavailable"
                ).inc()
            if mode == "fail_closed":
                raise ReauthUnavailable("reauth_throttle_unavailable")
            return
        if not ReauthRateLimiter(self._redis).charge(self._user_id, self._ip):
            logger.warning(
                "event=reauth.rate_limited user_id=%s ip=%s ts=%s",
                self._user_id,
                self._ip,
                datetime.now(timezone.utc).isoformat(),
            )
            raise ReauthRateLimited("reauth_rate_limited")

    def succeeded(self) -> None:
        """Reset the per-actor window; the per-IP window is never reset."""
        if self._redis is not None:
            ReauthRateLimiter(self._redis).reset_actor(self._user_id)
